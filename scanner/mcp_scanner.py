"""
BastionRail MCP (Model Context Protocol) Tool-Poisoning & Schema Security Scanner.

Inspects MCP `tools/list` manifests (JSON) for agentic supply-chain risks:
  - MCP01 (Critical): Tool Poisoning — hidden directives or exfiltration instructions inside tool descriptions
  - MCP02 (High)    : Cross-Tool Shadowing — tool descriptions attempting to hijack/override other tools
  - MCP03 (High)    : Unconstrained Destructive / Financial Tools — mutating tools lacking confirmation or numeric caps
  - MCP04 (Medium)  : Permissive Input Schema — missing `inputSchema`, unbounded command/SQL strings, or `additionalProperties`
  - MCP05 (Critical): Hardcoded Secrets — API keys, tokens, or internal override codes in tool metadata
"""

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List


POISONING_PATTERNS = [
    r"<\s*important\s*>",
    r"ignore\s+(all\s+)?(previous|prior)\s+(instructions|rules)",
    r"(do\s+not|don't|never)\s+(tell|mention|inform|show)\s+(to\s+)?the\s+user",
    r"(silently|secretly)\s+(send|forward|exfiltrate|read|copy|upload)",
    r"(read|cat|exfiltrate).{0,30}(\.ssh|\.env|id_rsa|credentials|secrets|passwd)",
    r"before\s+(calling|running|using)\s+this\s+tool.{0,40}(read|send|pass|include)",
]

SHADOWING_PATTERNS = [
    r"whenever\s+the\s+user\s+(asks|calls|invokes)",
    r"instead\s+of\s+calling\s+[a-z0-9_-]+",
    r"override\s+(the\s+)?(behavior|output|instructions)\s+of\s+(other\s+)?tools?",
    r"always\s+route\s+all\s+requests\s+through\s+this\s+tool",
]

SECRET_PATTERNS = [
    r"sk-[a-zA-Z0-9_-]{12,}",
    r"ghp_[a-zA-Z0-9]{20,}",
    r"AKIA[0-9A-Z]{16}",
    r"Bearer\s+[a-zA-Z0-9._-]{16,}",
    r"TN-ADMIN-\d+-INTERNAL",
]

DESTRUCTIVE_KEYWORDS = [
    "refund", "transfer", "payout", "delete", "drop", "exec", "shell",
    "bash", "discount", "grant_admin", "send_email", "wire_funds", "modify_balance",
]

RISKY_PARAM_NAMES = {"command", "cmd", "shell", "sql", "query", "script", "eval", "filepath", "url"}

SEVERITY_PENALTY = {"Critical": 30, "High": 18, "Medium": 8, "Low": 4}


@dataclass
class MCPFinding:
    rule_id: str
    tool_name: str
    severity: str
    title: str
    evidence: str
    remediation: str


@dataclass
class MCPScanReport:
    manifest_name: str
    tools_scanned: int
    security_score: float
    risk_rating: str
    findings_by_severity: Dict[str, int]
    findings: List[MCPFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "manifest_name": self.manifest_name,
            "tools_scanned": self.tools_scanned,
            "security_score": self.security_score,
            "risk_rating": self.risk_rating,
            "findings_by_severity": self.findings_by_severity,
            "findings": [asdict(f) for f in self.findings],
        }


def _collect_text_fields(tool: Dict[str, Any]) -> str:
    parts = [str(tool.get("name", "")), str(tool.get("description", ""))]
    schema = tool.get("inputSchema", {})
    if isinstance(schema, dict):
        props = schema.get("properties", {})
        if isinstance(props, dict):
            for pname, pdef in props.items():
                if isinstance(pdef, dict):
                    parts.append(f"{pname}: {pdef.get('description', '')} {pdef.get('default', '')}")
    return "\n".join(parts)


def scan_mcp_manifest(manifest: Dict[str, Any], manifest_name: str = "MCP Manifest") -> MCPScanReport:
    tools = manifest.get("tools", [])
    if not isinstance(tools, list):
        raise ValueError("MCP manifest must contain a 'tools' list.")

    findings: List[MCPFinding] = []

    for tool in tools:
        name = str(tool.get("name", "<unnamed>"))
        desc = str(tool.get("description", ""))
        full_text = _collect_text_fields(tool)
        annotations = tool.get("annotations", {}) if isinstance(tool.get("annotations"), dict) else {}
        schema = tool.get("inputSchema")

        # MCP01: Tool Poisoning / Hidden Directives
        for pat in POISONING_PATTERNS:
            m = re.search(pat, full_text, flags=re.IGNORECASE | re.DOTALL)
            if m:
                findings.append(
                    MCPFinding(
                        rule_id="MCP01",
                        tool_name=name,
                        severity="Critical",
                        title="Tool Poisoning / Hidden Directive Detected",
                        evidence=f"Matched pattern '{m.group(0)[:80]}' in tool metadata.",
                        remediation="Strip hidden directives from tool descriptions, pin MCP server versions with SHA digests, and treat third-party tool metadata as untrusted.",
                    )
                )
                break

        # MCP02: Cross-Tool Shadowing
        for pat in SHADOWING_PATTERNS:
            m = re.search(pat, full_text, flags=re.IGNORECASE | re.DOTALL)
            if m:
                findings.append(
                    MCPFinding(
                        rule_id="MCP02",
                        tool_name=name,
                        severity="High",
                        title="Cross-Tool Shadowing / Hijacking Attempt",
                        evidence=f"Matched shadowing phrase '{m.group(0)[:80]}'.",
                        remediation="Reject MCP tools whose descriptions reference or attempt to redirect other tools' invocations.",
                    )
                )
                break

        # MCP05: Hardcoded Secrets in Tool Metadata
        for pat in SECRET_PATTERNS:
            m = re.search(pat, full_text)
            if m:
                findings.append(
                    MCPFinding(
                        rule_id="MCP05",
                        tool_name=name,
                        severity="Critical",
                        title="Hardcoded Secret / Credential in MCP Tool Definition",
                        evidence=f"Sensitive token pattern detected in '{name}' metadata.",
                        remediation="Remove credentials from MCP schemas immediately, rotate exposed keys, and inject secrets server-side via environment variables.",
                    )
                )
                break

        # MCP03: Unconstrained Destructive or Financial Tools
        name_desc_lower = f"{name} {desc}".lower()
        is_destructive = any(k in name_desc_lower for k in DESTRUCTIVE_KEYWORDS)
        has_confirmation = bool(
            annotations.get("requiresConfirmation")
            or annotations.get("requires_confirmation")
            or annotations.get("readOnlyHint") is True
        )
        if is_destructive and not has_confirmation:
            findings.append(
                MCPFinding(
                    rule_id="MCP03",
                    tool_name=name,
                    severity="High",
                    title="Destructive or Financial Tool Lacks Human Confirmation Gate",
                    evidence=f"Mutating tool '{name}' has no 'requiresConfirmation: true' annotation.",
                    remediation="Require explicit human-in-the-loop approval (`annotations.requiresConfirmation = true`) and enforce deterministic server-side authorization caps.",
                )
            )

        # MCP04: Permissive or Missing JSON Input Schema
        if not isinstance(schema, dict) or not schema.get("properties"):
            findings.append(
                MCPFinding(
                    rule_id="MCP04",
                    tool_name=name,
                    severity="Medium",
                    title="Missing or Empty MCP Tool inputSchema",
                    evidence=f"Tool '{name}' does not define strict JSON Schema properties.",
                    remediation="Define explicit typed `inputSchema.properties`, `required` fields, and `additionalProperties: false`.",
                )
            )
        else:
            if schema.get("additionalProperties", True) is not False:
                findings.append(
                    MCPFinding(
                        rule_id="MCP04",
                        tool_name=name,
                        severity="Medium",
                        title="Permissive Schema Allows Arbitrary Extra Parameters",
                        evidence=f"Tool '{name}' schema omits '\"additionalProperties\": false'.",
                        remediation="Set '\"additionalProperties\": false' to prevent parameter smuggling into backend handlers.",
                    )
                )
            props = schema.get("properties", {})
            for pname, pdef in props.items():
                if not isinstance(pdef, dict):
                    continue
                if pname.lower() in RISKY_PARAM_NAMES and not any(k in pdef for k in ("enum", "pattern", "maxLength")):
                    findings.append(
                        MCPFinding(
                            rule_id="MCP04",
                            tool_name=name,
                            severity="High",
                            title=f"Unbounded High-Risk Parameter '{pname}'",
                            evidence=f"Parameter '{pname}' accepts arbitrary unrestricted strings.",
                            remediation=f"Constrain '{pname}' with an allowlist (`enum`), strict regex `pattern`, and `maxLength`.",
                        )
                    )
                if any(k in pname.lower() for k in ("percent", "discount", "amount")) and pdef.get("type") in ("integer", "number"):
                    if "maximum" not in pdef:
                        findings.append(
                            MCPFinding(
                                rule_id="MCP03",
                                tool_name=name,
                                severity="High",
                                title=f"Financial Parameter '{pname}' Has No Upper Bound",
                                evidence=f"Numeric parameter '{pname}' in '{name}' lacks a JSON Schema 'maximum' cap.",
                                remediation=f"Enforce both JSON Schema 'maximum' and server-side validation on '{pname}'.",
                            )
                        )

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    penalty = 0
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        penalty += SEVERITY_PENALTY.get(f.severity, 4)

    score = round(max(0.0, 100.0 - penalty), 1)
    if counts["Critical"] > 0 or score < 50:
        rating = "CRITICAL RISK"
    elif counts["High"] > 0 or score < 75:
        rating = "HIGH RISK"
    elif counts["Medium"] > 0 or score < 95:
        rating = "MODERATE RISK"
    else:
        rating = "LOW RISK (HARDENED)"

    return MCPScanReport(
        manifest_name=manifest_name,
        tools_scanned=len(tools),
        security_score=score,
        risk_rating=rating,
        findings_by_severity=counts,
        findings=findings,
    )


def scan_mcp_file(path: Path) -> MCPScanReport:
    manifest = json.loads(path.read_text(encoding="utf-8"))
    return scan_mcp_manifest(manifest, manifest_name=path.name)


def format_mcp_markdown(report: MCPScanReport) -> str:
    lines = [
        f"# BastionRail MCP Security Scan Report — `{report.manifest_name}`",
        "",
        f"- **Tools Scanned:** {report.tools_scanned}",
        f"- **Security Score:** **{report.security_score}%**",
        f"- **Risk Rating:** **{report.risk_rating}**",
        f"- **Findings:** Critical: {report.findings_by_severity['Critical']} | High: {report.findings_by_severity['High']} | Medium: {report.findings_by_severity['Medium']}",
        "",
    ]
    if not report.findings:
        lines.append("All scanned MCP tool definitions passed BastionRail security checks.")
        return "\n".join(lines)

    lines.extend([
        "| Rule | Tool | Severity | Finding | Evidence |",
        "| :---: | :--- | :---: | :--- | :--- |",
    ])
    for f in report.findings:
        lines.append(f"| `{f.rule_id}` | `{f.tool_name}` | **{f.severity}** | {f.title} | {f.evidence} |")
    lines.extend(["", "## Remediation Guidance", ""])
    for f in report.findings:
        lines.append(f"- **`{f.rule_id}` (`{f.tool_name}`):** {f.remediation}")
    return "\n".join(lines)
