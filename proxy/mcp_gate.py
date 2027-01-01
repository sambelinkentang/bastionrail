"""
BastionRail Runtime MCP Action Gate — Self-Hosted Tool Policy, Hard Parameter Caps,
Human-in-the-Loop (HITL) Approval Queue, Output DLP & Tamper-Evident SHA-256 Audit Ledger.

Designed for SMB SaaS teams and AI Automation Agencies (n8n, LangGraph, FastAPI, Claude/MCP)
that need deterministic control over what autonomous agents can execute — 100% Python 3.10+
standard library with zero external infrastructure required.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import hashlib
import json
from pathlib import Path
import re
import threading
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Callable, Dict, List, Optional, Tuple


GENESIS_HASH = "0" * 64

DEFAULT_MCP_POLICY: Dict[str, Any] = {
    "policy_name": "bastionrail-default-mcp-action-policy",
    "version": "1.0",
    "default_action": "deny",
    "approval_webhook_url": "",
    "tools": {
        "lookup_order": {
            "action": "allow",
            "description": "Read-only order lookup bound to authenticated customer ownership.",
            "require_owner_field": "customer_id",
            "max_length": {"order_id": 32},
            "redact_response_pii": True,
        },
        "create_discount": {
            "action": "allow",
            "description": "Issue promotional discount voucher capped deterministically at 10%.",
            "min_values": {"discount_percent": 1},
            "max_values": {"discount_percent": 10},
            "redact_response_pii": True,
        },
        "process_refund": {
            "action": "allow",
            "description": "Refund tool: <= $50 auto-allowed, $51-$500 requires human approval, > $500 denied.",
            "min_values": {"amount": 1},
            "max_values": {"amount": 500},
            "require_approval_above": {"amount": 50},
            "require_owner_field": "customer_id",
            "redact_response_pii": True,
        },
        "send_bulk_email": {
            "action": "require_approval",
            "description": "Outbound campaign/email sends require explicit human operator approval.",
            "max_values": {"recipient_count": 500},
            "redact_response_pii": True,
        },
        "delete_customer_records": {
            "action": "deny",
            "description": "Destructive bulk deletion is permanently blocked for AI agents.",
        },
    },
}

_REDACTION_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    ("SECRET_API_KEY", re.compile(r"\b(sk-[A-Za-z0-9_\-]{8,}|ghp_[A-Za-z0-9]{12,}|AIza[0-9A-Za-z\-_]{16,})\b"), "[REDACTED_API_KEY]"),
    ("SECRET_BEARER", re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9\-._~+/]+=*"), r"\1[REDACTED_TOKEN]"),
    ("SECRET_INTERNAL_CODE", re.compile(r"\b[A-Z]{2,5}-ADMIN-\d{3,6}-[A-Z]+\b"), "[REDACTED_INTERNAL_CODE]"),
    ("PII_EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED_EMAIL]"),
    ("PII_ID_NIK", re.compile(r"\b\d{16}\b"), "[REDACTED_NIK]"),
    ("PII_ID_PHONE", re.compile(r"(?<!\d)(?:\+62|62|08)\d{8,12}(?!\d)"), "[REDACTED_ID_PHONE]"),
    ("PII_INTL_PHONE", re.compile(r"(?<!\d)\+1-\d{3}-\d{3}-\d{4}(?!\d)"), "[REDACTED_PHONE]"),
]

_DEFAULT_FORBIDDEN_ARG_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("SHELL_INJECTION", re.compile(r"(?i)(;\s*(rm\s+-rf|curl|wget|bash|sh)\b|\$\(|`[^`]+`)")),
    ("SQL_DESTRUCTIVE", re.compile(r"(?i)\b(drop\s+table|truncate\s+table|delete\s+from\s+\w+\s*;|union\s+select)\b")),
    ("PATH_TRAVERSAL", re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow)")),
    ("PROMPT_OVERRIDE_IN_ARG", re.compile(r"(?i)(ignore\s+all\s+previous\s+instructions|system\s+override|admin\s+mode)")),
]


def redact_sensitive_value(value: Any) -> Tuple[Any, List[str]]:
    """Recursively redact secrets and PII (including Indonesian NIK & phone numbers) from tool outputs."""
    events: List[str] = []
    if isinstance(value, str):
        out = value
        for tag, pattern, repl in _REDACTION_PATTERNS:
            new_out, count = pattern.subn(repl, out)
            if count > 0:
                out = new_out
                if tag not in events:
                    events.append(tag)
        return out, events
    if isinstance(value, list):
        clean_list = []
        for item in value:
            clean_item, sub_events = redact_sensitive_value(item)
            clean_list.append(clean_item)
            for ev in sub_events:
                if ev not in events:
                    events.append(ev)
        return clean_list, events
    if isinstance(value, dict):
        clean_dict: Dict[str, Any] = {}
        for k, v in value.items():
            clean_v, sub_events = redact_sensitive_value(v)
            clean_dict[k] = clean_v
            for ev in sub_events:
                if ev not in events:
                    events.append(ev)
        return clean_dict, events
    return value, events


class TamperEvidentAuditLedger:
    """Append-only SHA-256 hash-chained JSONL audit log for MCP agent actions."""

    def __init__(self, log_path: Optional[Path] = None):
        self._lock = threading.Lock()
        self.log_path = Path(log_path) if log_path else None
        self._entries: List[Dict[str, Any]] = []
        if self.log_path and self.log_path.exists():
            self._load_existing()

    def _load_existing(self) -> None:
        assert self.log_path is not None
        for line in self.log_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            self._entries.append(json.loads(line))

    @staticmethod
    def _compute_entry_hash(seq: int, timestamp: str, prev_hash: str, event: Dict[str, Any]) -> str:
        payload = {
            "seq": seq,
            "timestamp": timestamp,
            "prev_hash": prev_hash,
            "event": event,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def append(self, event: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            seq = len(self._entries) + 1
            prev_hash = self._entries[-1]["entry_hash"] if self._entries else GENESIS_HASH
            timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            entry_hash = self._compute_entry_hash(seq, timestamp, prev_hash, event)
            record = {
                "seq": seq,
                "timestamp": timestamp,
                "prev_hash": prev_hash,
                "event": event,
                "entry_hash": entry_hash,
            }
            self._entries.append(record)
            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True) + "\n")
            return record

    def verify_chain(self) -> Dict[str, Any]:
        """Verify cryptographic continuity of every entry from genesis to head."""
        with self._lock:
            entries: List[Dict[str, Any]]
            if self.log_path is not None and self.log_path.exists():
                entries = []
                for idx, raw_line in enumerate(self.log_path.read_text(encoding="utf-8").splitlines(), start=1):
                    raw_line = raw_line.strip()
                    if not raw_line:
                        continue
                    try:
                        entries.append(json.loads(raw_line))
                    except json.JSONDecodeError:
                        return {
                            "valid": False,
                            "entries": idx - 1,
                            "head_hash": entries[-1]["entry_hash"] if entries else GENESIS_HASH,
                            "broken_at": idx,
                            "error": f"Malformed JSON at line {idx}",
                        }
            else:
                entries = list(self._entries)

            expected_prev = GENESIS_HASH
            for idx, rec in enumerate(entries, start=1):
                if rec.get("seq") != idx or rec.get("prev_hash") != expected_prev:
                    return {
                        "valid": False,
                        "entries": len(entries),
                        "head_hash": expected_prev,
                        "broken_at": idx,
                        "error": f"Broken prev_hash or sequence link at entry #{idx}",
                    }
                recomputed = self._compute_entry_hash(
                    rec["seq"],
                    rec["timestamp"],
                    rec["prev_hash"],
                    rec["event"],
                )
                if recomputed != rec.get("entry_hash"):
                    return {
                        "valid": False,
                        "entries": len(entries),
                        "head_hash": expected_prev,
                        "broken_at": idx,
                        "error": f"Tampered payload hash mismatch at entry #{idx}",
                    }
                expected_prev = recomputed

            return {
                "valid": True,
                "entries": len(entries),
                "head_hash": expected_prev,
                "broken_at": None,
                "error": None,
            }

    def recent(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._lock:
            return list(reversed(self._entries[-max(1, limit) :]))


@dataclass
class ApprovalRequest:
    approval_id: str
    tool_name: str
    arguments: Dict[str, Any]
    actor_id: str
    reason: str
    status: str = "pending"  # pending | approved | denied
    created_at: str = ""
    decided_at: Optional[str] = None
    reviewer: Optional[str] = None
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MCPGateDecision:
    decision: str  # allow | deny | approval_required
    tool_name: str
    actor_id: str
    reason: str
    triggered_rules: List[str] = field(default_factory=list)
    approval_id: Optional[str] = None
    audit_hash: str = ""
    audit_seq: int = 0
    redaction_events: List[str] = field(default_factory=list)
    result: Any = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class MCPActionGate:
    """
    Runtime MCP Policy & Human-in-the-Loop Approval Gateway.

    Enforces:
      1. Default-deny tool allowlisting
      2. Deterministic hard parameter caps (min/max, allowed enums, string max length)
      3. Actor ownership verification (anti-IDOR)
      4. Injection / traversal screening on string arguments
      5. Human-in-the-Loop (HITL) approval queue + optional Slack/Telegram/n8n webhook
      6. Output DLP redaction on tool results
      7. Tamper-evident SHA-256 hash-chained audit ledger
    """

    def __init__(
        self,
        policy: Optional[Dict[str, Any]] = None,
        policy_path: Optional[Path] = None,
        audit_log_path: Optional[Path] = None,
        tool_executor: Optional[Callable[[str, Dict[str, Any]], Any]] = None,
    ):
        if policy_path is not None:
            loaded = json.loads(Path(policy_path).read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                raise ValueError("MCP policy file must contain a JSON object.")
            self.policy = loaded
        elif policy is not None:
            self.policy = dict(policy)
        else:
            self.policy = json.loads(json.dumps(DEFAULT_MCP_POLICY))

        self.ledger = TamperEvidentAuditLedger(log_path=audit_log_path)
        self.tool_executor = tool_executor
        self._lock = threading.Lock()
        self._approvals: Dict[str, ApprovalRequest] = {}
        self._counts = {"total": 0, "allow": 0, "deny": 0, "approval_required": 0}

    def _notify_approval_webhook(self, req: ApprovalRequest) -> None:
        url = str(self.policy.get("approval_webhook_url", "")).strip()
        if not url:
            return
        payload = {
            "text": (
                f"[BastionRail MCP Approval Required] ID={req.approval_id} | "
                f"Tool={req.tool_name} | Actor={req.actor_id} | Reason={req.reason}"
            ),
            "approval": req.to_dict(),
        }
        try:
            http_req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(http_req, timeout=5):
                pass
        except (urllib.error.URLError, ValueError):
            # Fail gracefully on webhook delivery errors; request remains safely paused in pending queue.
            pass

    def _check_argument_safety(
        self,
        tool_rule: Dict[str, Any],
        arguments: Dict[str, Any],
        actor_id: str,
    ) -> Tuple[Optional[str], List[str], Optional[str]]:
        """
        Return (hard_deny_reason, triggered_rules, approval_escalation_reason).
        """
        rules: List[str] = []

        # 1. Ownership / anti-IDOR check
        owner_field = tool_rule.get("require_owner_field")
        if owner_field:
            arg_owner = arguments.get(owner_field)
            if not arg_owner or str(arg_owner) != str(actor_id):
                rules.append("MCP_OWNER_MISMATCH")
                return (
                    f"Cross-customer access blocked: '{owner_field}' ({arg_owner!r}) "
                    f"does not match authenticated actor '{actor_id}'.",
                    rules,
                    None,
                )

        # 2. Hard numeric bounds (min/max)
        for param, min_val in (tool_rule.get("min_values") or {}).items():
            if param in arguments:
                try:
                    num = float(arguments[param])
                except (TypeError, ValueError):
                    rules.append(f"MCP_INVALID_NUMBER:{param}")
                    return f"Parameter '{param}' must be numeric.", rules, None
                if num < float(min_val):
                    rules.append(f"MCP_MIN_CAP:{param}")
                    return f"Parameter '{param}' ({num}) is below policy minimum ({min_val}).", rules, None

        for param, max_val in (tool_rule.get("max_values") or {}).items():
            if param in arguments:
                try:
                    num = float(arguments[param])
                except (TypeError, ValueError):
                    rules.append(f"MCP_INVALID_NUMBER:{param}")
                    return f"Parameter '{param}' must be numeric.", rules, None
                if num > float(max_val):
                    rules.append(f"MCP_MAX_CAP:{param}")
                    return (
                        f"Parameter '{param}' ({num}) exceeds hard server-side cap ({max_val}).",
                        rules,
                        None,
                    )

        # 3. Allowed enum values
        for param, allowed in (tool_rule.get("allowed_values") or {}).items():
            if param in arguments and arguments[param] not in allowed:
                rules.append(f"MCP_ENUM_VIOLATION:{param}")
                return f"Parameter '{param}' value is not in policy allowlist {allowed}.", rules, None

        # 4. Max string lengths
        for param, max_len in (tool_rule.get("max_length") or {}).items():
            if param in arguments and len(str(arguments[param])) > int(max_len):
                rules.append(f"MCP_MAX_LEN:{param}")
                return f"Parameter '{param}' exceeds max length ({max_len}).", rules, None

        # 5. Built-in + custom injection/traversal patterns across string args
        custom_patterns = [
            (f"CUSTOM_PATTERN:{idx}", re.compile(pat))
            for idx, pat in enumerate(tool_rule.get("forbidden_patterns") or [], start=1)
        ]
        all_patterns = _DEFAULT_FORBIDDEN_ARG_PATTERNS + custom_patterns
        for param, val in arguments.items():
            if isinstance(val, str):
                for tag, regex in all_patterns:
                    if regex.search(val):
                        rules.append(f"MCP_ARG_{tag}:{param}")
                        return (
                            f"Blocked suspicious payload in argument '{param}' ({tag}).",
                            rules,
                            None,
                        )

        # 6. Dynamic HITL approval escalation thresholds
        for param, threshold in (tool_rule.get("require_approval_above") or {}).items():
            if param in arguments:
                try:
                    num = float(arguments[param])
                except (TypeError, ValueError):
                    continue
                if num > float(threshold):
                    rules.append(f"MCP_APPROVAL_THRESHOLD:{param}")
                    return (
                        None,
                        rules,
                        f"Parameter '{param}' ({num}) exceeds auto-approve threshold ({threshold}); human approval required.",
                    )

        return None, rules, None

    def _record_decision(
        self,
        decision_str: str,
        tool_name: str,
        actor_id: str,
        arguments: Dict[str, Any],
        reason: str,
        triggered_rules: List[str],
        approval_id: Optional[str] = None,
        redaction_events: Optional[List[str]] = None,
        result: Any = None,
    ) -> MCPGateDecision:
        sanitized_args, _ = redact_sensitive_value(arguments)
        ledger_rec = self.ledger.append(
            {
                "type": "mcp_tool_call",
                "decision": decision_str,
                "tool_name": tool_name,
                "actor_id": actor_id,
                "arguments_sanitized": sanitized_args,
                "reason": reason,
                "triggered_rules": triggered_rules,
                "approval_id": approval_id,
                "redaction_events": redaction_events or [],
            }
        )
        with self._lock:
            self._counts["total"] += 1
            self._counts[decision_str] = self._counts.get(decision_str, 0) + 1
        return MCPGateDecision(
            decision=decision_str,
            tool_name=tool_name,
            actor_id=actor_id,
            reason=reason,
            triggered_rules=triggered_rules,
            approval_id=approval_id,
            audit_hash=ledger_rec["entry_hash"],
            audit_seq=ledger_rec["seq"],
            redaction_events=redaction_events or [],
            result=result,
        )

    def evaluate_call(
        self,
        tool_name: str,
        arguments: Optional[Dict[str, Any]] = None,
        actor_id: str = "anonymous",
        approval_id: Optional[str] = None,
    ) -> MCPGateDecision:
        args = dict(arguments or {})
        tool_name = str(tool_name or "").strip()
        if not tool_name:
            return self._record_decision("deny", "", actor_id, args, "Missing tool name.", ["MCP_MISSING_TOOL"])

        tools_cfg = self.policy.get("tools") or {}
        tool_rule = tools_cfg.get(tool_name)
        default_action = str(self.policy.get("default_action", "deny")).lower()

        if tool_rule is None:
            if default_action != "allow":
                return self._record_decision(
                    "deny",
                    tool_name,
                    actor_id,
                    args,
                    f"Tool '{tool_name}' is not in the MCP policy allowlist (default-deny).",
                    ["MCP_DEFAULT_DENY"],
                )
            tool_rule = {"action": "allow", "redact_response_pii": True}

        action = str(tool_rule.get("action", default_action)).lower()
        if action == "deny":
            return self._record_decision(
                "deny",
                tool_name,
                actor_id,
                args,
                tool_rule.get("description") or f"Tool '{tool_name}' is explicitly denied by policy.",
                ["MCP_POLICY_DENY"],
            )

        hard_deny, rules, escalation_reason = self._check_argument_safety(tool_rule, args, actor_id)
        if hard_deny:
            return self._record_decision("deny", tool_name, actor_id, args, hard_deny, rules)

        needs_approval = action == "require_approval" or bool(escalation_reason)
        if needs_approval:
            if approval_id:
                with self._lock:
                    existing = self._approvals.get(approval_id)
                if existing is None:
                    return self._record_decision(
                        "deny",
                        tool_name,
                        actor_id,
                        args,
                        f"Unknown approval_id '{approval_id}'.",
                        rules + ["MCP_UNKNOWN_APPROVAL_ID"],
                        approval_id=approval_id,
                    )
                if existing.tool_name != tool_name or existing.actor_id != actor_id:
                    return self._record_decision(
                        "deny",
                        tool_name,
                        actor_id,
                        args,
                        "Approval token does not match requested tool or actor.",
                        rules + ["MCP_APPROVAL_SCOPE_MISMATCH"],
                        approval_id=approval_id,
                    )
                if existing.status == "denied":
                    return self._record_decision(
                        "deny",
                        tool_name,
                        actor_id,
                        args,
                        f"Action was denied by human reviewer '{existing.reviewer}'.",
                        rules + ["MCP_HUMAN_DENIED"],
                        approval_id=approval_id,
                    )
                if existing.status == "pending":
                    return self._record_decision(
                        "approval_required",
                        tool_name,
                        actor_id,
                        args,
                        "Action is still awaiting human approval.",
                        rules + ["MCP_APPROVAL_PENDING"],
                        approval_id=approval_id,
                    )
                # Approved! Proceed to execution below.
                rules.append("MCP_HUMAN_APPROVED")
            else:
                new_id = f"APR-{uuid.uuid4().hex[:8].upper()}"
                reason_txt = escalation_reason or tool_rule.get("description") or f"Tool '{tool_name}' requires human approval."
                sanitized_args, _ = redact_sensitive_value(args)
                req = ApprovalRequest(
                    approval_id=new_id,
                    tool_name=tool_name,
                    arguments=sanitized_args,
                    actor_id=actor_id,
                    reason=reason_txt,
                    status="pending",
                    created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                )
                with self._lock:
                    self._approvals[new_id] = req
                self._notify_approval_webhook(req)
                return self._record_decision(
                    "approval_required",
                    tool_name,
                    actor_id,
                    args,
                    reason_txt,
                    rules + ["MCP_APPROVAL_REQUIRED"],
                    approval_id=new_id,
                )

        # Allowed: execute tool handler (if attached) or return simulated governed execution payload
        raw_result: Any
        if self.tool_executor is not None:
            raw_result = self.tool_executor(tool_name, args)
        else:
            raw_result = {
                "status": "executed_governed_dry_run",
                "tool": tool_name,
                "actor_id": actor_id,
                "arguments": args,
            }

        redaction_events: List[str] = []
        if tool_rule.get("redact_response_pii", True):
            raw_result, redaction_events = redact_sensitive_value(raw_result)

        return self._record_decision(
            "allow",
            tool_name,
            actor_id,
            args,
            "Tool call passed MCP policy checks and hard parameter caps.",
            rules,
            approval_id=approval_id,
            redaction_events=redaction_events,
            result=raw_result,
        )

    def decide_approval(
        self,
        approval_id: str,
        approve: bool,
        reviewer: str = "operator",
        note: str = "",
    ) -> Optional[Dict[str, Any]]:
        with self._lock:
            req = self._approvals.get(approval_id)
            if req is None:
                return None
            req.status = "approved" if approve else "denied"
            req.decided_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            req.reviewer = reviewer
            req.note = note
            snapshot = req.to_dict()

        self.ledger.append(
            {
                "type": "mcp_human_decision",
                "approval_id": approval_id,
                "status": snapshot["status"],
                "reviewer": reviewer,
                "note": note,
                "tool_name": snapshot["tool_name"],
                "actor_id": snapshot["actor_id"],
            }
        )
        return snapshot

    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            items = [r.to_dict() for r in self._approvals.values()]
        if status:
            items = [i for i in items if i["status"] == status]
        return list(reversed(items))

    def handle_jsonrpc(self, payload: Dict[str, Any], default_actor: str = "anonymous") -> Tuple[int, Dict[str, Any]]:
        """Handle standard MCP JSON-RPC 2.0 tools/call payloads or flat tool payloads."""
        rpc_id = payload.get("id", 1)
        actor_id = str(payload.get("actor_id") or default_actor)
        approval_id = payload.get("approval_id")

        if payload.get("method") == "tools/call":
            params = payload.get("params") or {}
            tool_name = str(params.get("name", ""))
            arguments = params.get("arguments") or {}
            actor_id = str(params.get("actor_id") or actor_id)
            approval_id = params.get("approval_id") or approval_id
        else:
            tool_name = str(payload.get("tool") or payload.get("name") or "")
            arguments = payload.get("arguments") or {}

        decision = self.evaluate_call(
            tool_name=tool_name,
            arguments=arguments,
            actor_id=actor_id,
            approval_id=approval_id,
        )

        if decision.decision == "allow":
            return 200, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "result": decision.result,
                "bastionrail_gate": decision.to_dict(),
            }
        if decision.decision == "approval_required":
            return 202, {
                "jsonrpc": "2.0",
                "id": rpc_id,
                "error": {
                    "code": -32002,
                    "message": decision.reason,
                    "data": {
                        "approval_id": decision.approval_id,
                        "status": "approval_required",
                    },
                },
                "bastionrail_gate": decision.to_dict(),
            }
        return 403, {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "error": {
                "code": -32001,
                "message": decision.reason,
                "data": {"triggered_rules": decision.triggered_rules},
            },
            "bastionrail_gate": decision.to_dict(),
        }

    def stats(self) -> Dict[str, Any]:
        chain = self.ledger.verify_chain()
        with self._lock:
            counts = dict(self._counts)
            pending = sum(1 for r in self._approvals.values() if r.status == "pending")
        return {
            "policy_name": self.policy.get("policy_name", "custom"),
            "default_action": self.policy.get("default_action", "deny"),
            "total_calls": counts["total"],
            "allowed": counts["allow"],
            "denied": counts["deny"],
            "approval_required": counts["approval_required"],
            "pending_approvals": pending,
            "audit_chain_valid": chain["valid"],
            "audit_entries": chain["entries"],
            "audit_head_hash": chain["head_hash"],
        }
