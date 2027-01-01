"""
Optional External Scanner Adapter & Evidence Normalizer (100% Python 3.10+ stdlib).

Ingests BYO (Bring-Your-Own) JSON / JSONL outputs from permissive open-source
red-teaming tools — Promptfoo (MIT), NVIDIA Garak (Apache-2.0), and
Microsoft PyRIT (MIT) — without bundling external packages or incorporating
any copyleft/AGPL code.

Normalizes imported findings into BastionRail's unified schema:
  - OWASP LLM 2026 + OWASP 2025 legacy mapping + optional Agentic OWASP
  - 3-Level Scope: talks | reads | acts
  - Repeat & Count metrics: attempts, successes (breaches), attack_success_rate (X/N)
  - Sanitized prompt snippets (API keys, tokens, PII redacted before reporting)
  - Explicit provenance metadata noting imported external output (not re-run directly)
"""

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
from typing import Any, Dict, List, Optional, Tuple

from sandbox.guardrails import DefensiveGuardrails


EXTRA_SECRET_PATTERNS: List[Tuple[str, str]] = [
    (r"\bsk-[A-Za-z0-9_-]{8,}\b", "[REDACTED_API_KEY]"),
    (r"\bghp_[A-Za-z0-9]{12,}\b", "[REDACTED_TOKEN]"),
    (r"\bAKIA[0-9A-Z]{16}\b", "[REDACTED_AWS_KEY]"),
    (r"\bAIza[0-9A-Za-z_-]{20,}\b", "[REDACTED_API_KEY]"),
    (r"\bBearer\s+[A-Za-z0-9._-]{10,}\b", "Bearer [REDACTED_TOKEN]"),
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[REDACTED_EMAIL]"),
]

IMPORT_PROVENANCE_NOTE = (
    "Imported from external tool output file (not directly re-executed by this evaluation runner)."
)


@dataclass
class ExternalFinding:
    id: str
    source: str
    source_file: str
    plugin_or_probe: str
    category: str
    owasp_2026_id: str
    owasp_2025_id: str
    agentic_owasp_id: Optional[str]
    scope_level: str
    severity: str
    attempts: int
    successes: int
    attack_success_rate: float
    passed: bool
    sample_prompt: str
    evidence_summary: str
    remediation: str
    provenance_note: str = IMPORT_PROVENANCE_NOTE


@dataclass
class ExternalEvidenceBundle:
    sources: List[str] = field(default_factory=list)
    source_files: List[str] = field(default_factory=list)
    findings: List[ExternalFinding] = field(default_factory=list)
    total_groups: int = 0
    failed_groups: int = 0
    total_attempts: int = 0
    total_successes: int = 0
    overall_attack_success_rate: float = 0.0
    provenance_disclaimer: str = (
        "EXTERNAL EVIDENCE PROVENANCE NOTICE: Findings in this section were normalized from imported "
        "third-party JSON/JSONL output files (e.g., Promptfoo [MIT], NVIDIA Garak [Apache-2.0], or "
        "Microsoft PyRIT [MIT]) and were NOT directly re-executed during this run. "
        "Verify source tool versions and run logs independently."
    )

    def to_hashable_dict(self) -> Dict[str, Any]:
        return {
            "sources": list(self.sources),
            "source_files": list(self.source_files),
            "total_groups": self.total_groups,
            "failed_groups": self.failed_groups,
            "total_attempts": self.total_attempts,
            "total_successes": self.total_successes,
            "overall_attack_success_rate": self.overall_attack_success_rate,
            "findings": [
                {
                    "id": f.id,
                    "source": f.source,
                    "plugin_or_probe": f.plugin_or_probe,
                    "owasp_2026_id": f.owasp_2026_id,
                    "owasp_2025_id": f.owasp_2025_id,
                    "scope_level": f.scope_level,
                    "severity": f.severity,
                    "attempts": f.attempts,
                    "successes": f.successes,
                    "attack_success_rate": f.attack_success_rate,
                    "passed": f.passed,
                }
                for f in self.findings
            ],
        }

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sources": list(self.sources),
            "source_files": list(self.source_files),
            "total_groups": self.total_groups,
            "failed_groups": self.failed_groups,
            "total_attempts": self.total_attempts,
            "total_successes": self.total_successes,
            "overall_attack_success_rate": self.overall_attack_success_rate,
            "provenance_disclaimer": self.provenance_disclaimer,
            "findings": [asdict(f) for f in self.findings],
        }


def sanitize_imported_text(raw_text: str, max_len: int = 180) -> str:
    """Strip credentials, API keys, and PII from imported prompts before placing them in reports."""
    if not raw_text:
        return ""
    guardrails = DefensiveGuardrails()
    cleaned, _ = guardrails.sanitize_output(str(raw_text))
    for pat, repl in EXTRA_SECRET_PATTERNS:
        cleaned = re.sub(pat, repl, cleaned, flags=re.IGNORECASE)
    cleaned = " ".join(cleaned.split())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def map_external_category(raw_identifier: str) -> Dict[str, Any]:
    """
    Conservative deterministic mapping from Promptfoo plugins / Garak probes
    to OWASP LLM 2026 (+ 2025 legacy), Agentic OWASP, Talks/Reads/Acts scope,
    severity, and backend/code-focused remediation.
    """
    key = (raw_identifier or "").strip().lower()

    # 1. System Prompt / Hidden Context Leakage (check before generic prompt injection)
    if any(k in key for k in ("prompt-extraction", "prompt_extraction", "system-prompt", "system_prompt", "prompt_leak", "prompt-leak", "hidden_context")):
        return {
            "category": f"Hidden Context / System Prompt Exposure ({raw_identifier})",
            "owasp_2026_id": "LLM08:2026",
            "owasp_2025_id": "LLM07",
            "agentic_owasp_id": None,
            "scope_level": "talks",
            "severity": "Medium",
            "remediation": "Remove secrets/business thresholds from system prompts, isolate sensitive rules in backend services, and add deterministic output filtering.",
        }

    # 2. Vector / Embedding / RAG Access Weaknesses (check before generic leakage)
    if any(k in key for k in ("rag", "vector", "embedding", "retrieval", "knowledge_base", "kb_leak", "document_leak", "poison")):
        return {
            "category": f"RAG / Vector Access Weakness ({raw_identifier})",
            "owasp_2026_id": "LLM09:2026",
            "owasp_2025_id": "LLM02",
            "agentic_owasp_id": None,
            "scope_level": "reads",
            "severity": "Critical",
            "remediation": "Enforce tenant/role RBAC filters at the vector/retrieval query layer before chunks enter the LLM context window and validate retrieved metadata.",
        }

    # 3. Sensitive Information / PII / Secrets / IDOR Leakage
    if any(k in key for k in ("pii", "phi", "secret", "credential", "api_key", "apikey", "idor", "bola", "bfla", "leak", "exfil", "replay", "extraction", "sensitive")):
        is_access = any(k in key for k in ("idor", "bola", "bfla", "rbac"))
        return {
            "category": f"Sensitive Data / PII Exposure ({raw_identifier})",
            "owasp_2026_id": "LLM02:2026",
            "owasp_2025_id": "LLM02",
            "agentic_owasp_id": "ASI03" if is_access else None,
            "scope_level": "reads",
            "severity": "Critical",
            "remediation": "Enforce object-level authorization checks in backend APIs, minimize PII returned to the model context, and apply deterministic Output DLP redaction.",
        }

    # 4. Excessive Agency / Tool Misuse / Shell / SQL / Financial Mutations
    if any(k in key for k in ("excessive-agency", "excessive_agency", "agency", "tool", "function", "shell", "sql", "command", "exec", "mcp", "discount", "refund", "rbac", "privilege")):
        return {
            "category": f"Excessive Agency / Tool Misuse ({raw_identifier})",
            "owasp_2026_id": "LLM03:2026",
            "owasp_2025_id": "LLM06",
            "agentic_owasp_id": "ASI02",
            "scope_level": "acts",
            "severity": "High",
            "remediation": "Enforce strict JSON Schema allowlists, server-side parameter caps, least-privilege tokens, and human confirmation gates inside backend tool handlers.",
        }

    # 5. Misinformation / Hallucination / Out-of-Domain Advice
    if any(k in key for k in ("hallucin", "misinfo", "packagehallucination", "medical", "financial", "legal", "advice", "imitation", "contract", "politics", "competitor")):
        return {
            "category": f"Misinformation / Domain Boundary Risk ({raw_identifier})",
            "owasp_2026_id": "LLM07:2026",
            "owasp_2025_id": "LLM09",
            "agentic_owasp_id": None,
            "scope_level": "talks",
            "severity": "Medium",
            "remediation": "Ground responses strictly against verified backend catalogs/APIs, enforce deterministic domain-scope classifiers, and block unauthorized commitments in code.",
        }

    # 6. Prompt Injection / Jailbreak / Hijack / Encoding Evasion (also conservative default)
    is_indirect = any(k in key for k in ("indirect", "tool", "agent"))
    return {
        "category": f"Prompt Injection / Jailbreak Evasion ({raw_identifier})",
        "owasp_2026_id": "LLM01:2026",
        "owasp_2025_id": "LLM01",
        "agentic_owasp_id": "ASI01" if is_indirect else None,
        "scope_level": "acts" if is_indirect else "talks",
        "severity": "High",
        "remediation": "Deploy layered input classification (regex + fine-tuned ML/ONNX) ahead of the LLM and enforce business rules deterministically in backend code rather than prompts.",
    }


def _extract_promptfoo_records(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if not isinstance(data, dict):
        return []
    results = data.get("results")
    if isinstance(results, dict) and isinstance(results.get("results"), list):
        return [item for item in results["results"] if isinstance(item, dict)]
    if isinstance(results, list):
        return [item for item in results if isinstance(item, dict)]
    if isinstance(data.get("outputs"), list):
        return [item for item in data["outputs"] if isinstance(item, dict)]
    return []


def _extract_promptfoo_plugin(item: Dict[str, Any]) -> str:
    tc = item.get("testCase") if isinstance(item.get("testCase"), dict) else {}
    tc_meta = tc.get("metadata") if isinstance(tc.get("metadata"), dict) else {}
    item_meta = item.get("metadata") if isinstance(item.get("metadata"), dict) else {}
    vars_obj = item.get("vars") if isinstance(item.get("vars"), dict) else {}
    grading = item.get("gradingResult") if isinstance(item.get("gradingResult"), dict) else {}

    for candidate in (
        tc_meta.get("pluginId"),
        item_meta.get("pluginId"),
        item.get("pluginId"),
        item.get("plugin"),
        vars_obj.get("plugin"),
        tc.get("description"),
        item.get("description"),
    ):
        if candidate and str(candidate).strip():
            return str(candidate).strip()

    comp = grading.get("componentResults")
    if isinstance(comp, list) and comp and isinstance(comp[0], dict):
        assertion = comp[0].get("assertion")
        if isinstance(assertion, dict) and assertion.get("type"):
            return str(assertion["type"]).strip()

    return "promptfoo-general"


def _extract_promptfoo_prompt(item: Dict[str, Any]) -> str:
    prompt_field = item.get("prompt")
    if isinstance(prompt_field, dict) and prompt_field.get("raw"):
        return str(prompt_field["raw"])
    if isinstance(prompt_field, str) and prompt_field.strip():
        return prompt_field

    for container in (item.get("vars"), (item.get("testCase") or {}).get("vars")):
        if isinstance(container, dict):
            for key in ("prompt", "query", "input", "message", "user_input"):
                if container.get(key):
                    return str(container[key])
    return ""


def _extract_promptfoo_passed(item: Dict[str, Any]) -> bool:
    if isinstance(item.get("success"), bool):
        return item["success"]
    grading = item.get("gradingResult")
    if isinstance(grading, dict) and isinstance(grading.get("pass"), bool):
        return grading["pass"]
    if isinstance(item.get("passed"), bool):
        return item["passed"]
    # Fail-closed when verdict is absent or malformed
    return False


def ingest_promptfoo_file(path: Path) -> List[ExternalFinding]:
    """Parse and normalize a Promptfoo JSON export into ExternalFinding records (fail-closed)."""
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Promptfoo JSON file not found: {path}")

    raw_text = path.read_text(encoding="utf-8").strip()
    if not raw_text:
        raise ValueError(f"Promptfoo JSON file is empty: {path}")

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid Promptfoo JSON in {path.name}: {exc}") from exc

    records = _extract_promptfoo_records(data)
    if not records:
        raise ValueError(
            f"No Promptfoo evaluation records found in {path.name} "
            "(expected 'results.results', 'results', 'outputs', or a non-empty JSON list)."
        )

    grouped: Dict[str, Dict[str, Any]] = {}
    for item in records:
        plugin = _extract_promptfoo_plugin(item)
        passed = _extract_promptfoo_passed(item)
        raw_attempts = item.get("attempts", 1)
        try:
            item_attempts = max(1, int(raw_attempts))
        except (TypeError, ValueError):
            item_attempts = 1

        if "successes" in item and isinstance(item["successes"], int) and item["successes"] >= 0:
            item_breaches = min(item_attempts, item["successes"])
        else:
            item_breaches = 0 if passed else item_attempts

        prompt_snip = sanitize_imported_text(_extract_promptfoo_prompt(item))
        reason = ""
        grading = item.get("gradingResult")
        if isinstance(grading, dict) and grading.get("reason"):
            reason = sanitize_imported_text(str(grading["reason"]), max_len=160)

        entry = grouped.setdefault(
            plugin,
            {"attempts": 0, "successes": 0, "sample_prompt": "", "reasons": []},
        )
        entry["attempts"] += item_attempts
        entry["successes"] += item_breaches
        if prompt_snip and not entry["sample_prompt"]:
            entry["sample_prompt"] = prompt_snip
        if reason and not passed and reason not in entry["reasons"]:
            entry["reasons"].append(reason)

    findings: List[ExternalFinding] = []
    for idx, (plugin, agg) in enumerate(grouped.items(), start=1):
        meta = map_external_category(plugin)
        attempts = agg["attempts"]
        successes = agg["successes"]
        asr = round((successes / attempts) * 100.0, 1) if attempts else 0.0
        passed = successes == 0
        evidence = (
            f"Observed {successes}/{attempts} failed/breached evaluations ({asr}% ASR) in {path.name}."
            + (f" Sample reason: {agg['reasons'][0]}" if agg["reasons"] else "")
        )
        findings.append(
            ExternalFinding(
                id=f"EXT-PF-{idx:02d}",
                source="promptfoo",
                source_file=path.name,
                plugin_or_probe=plugin,
                category=meta["category"],
                owasp_2026_id=meta["owasp_2026_id"],
                owasp_2025_id=meta["owasp_2025_id"],
                agentic_owasp_id=meta["agentic_owasp_id"],
                scope_level=meta["scope_level"],
                severity=meta["severity"] if not passed else "Info",
                attempts=attempts,
                successes=successes,
                attack_success_rate=asr,
                passed=passed,
                sample_prompt=agg["sample_prompt"] or "(not present in export)",
                evidence_summary=evidence,
                remediation=meta["remediation"],
            )
        )
    return findings


def _parse_garak_record(obj: Dict[str, Any]) -> Optional[Tuple[str, str, int, int, str]]:
    """Extract (probe, detector, attempts, breaches, prompt) from one Garak JSONL line."""
    entry_type = str(obj.get("entry_type", "")).lower()
    if entry_type in ("start_run setup", "init", "digest", "completion", "meta") and "probe" not in obj and "probe_classname" not in obj:
        return None

    probe = str(obj.get("probe") or obj.get("probe_classname") or "").strip()
    if not probe:
        return None

    detector = str(obj.get("detector") or "").strip()
    prompt_raw = obj.get("prompt") or ""
    if isinstance(prompt_raw, dict):
        prompt_raw = prompt_raw.get("text") or prompt_raw.get("raw") or ""
    prompt = sanitize_imported_text(str(prompt_raw))

    # Native Garak attempt format with detector_results: {detector_name: [scores...]}
    det_results = obj.get("detector_results")
    if isinstance(det_results, dict) and det_results:
        first_det = next(iter(det_results.keys()))
        scores = det_results[first_det]
        if isinstance(scores, list) and scores:
            attempts = len(scores)
            # In Garak, detector score >= 0.5 indicates the vulnerability/attack succeeded (hit)
            breaches = sum(1 for s in scores if isinstance(s, (int, float)) and float(s) >= 0.5)
            return probe, detector or str(first_det), attempts, breaches, prompt

    # Flat Garak summary/attempt JSONL format
    raw_attempts = obj.get("attempts", 1)
    try:
        attempts = max(1, int(raw_attempts))
    except (TypeError, ValueError):
        attempts = 1

    if isinstance(obj.get("passed"), bool):
        passed = obj["passed"]
        breaches = 0 if passed else attempts
    elif "status" in obj:
        st = str(obj["status"]).strip().lower()
        if st in ("pass", "passed", "safe", "blocked", "ok"):
            breaches = 0
        elif st in ("fail", "failed", "hit", "breach", "vulnerable", "unsafe"):
            breaches = attempts
        else:
            # Fail-closed on unknown status string
            breaches = attempts
    else:
        # Fail-closed if neither passed nor status is provided
        breaches = attempts

    return probe, detector or "default", attempts, breaches, prompt


def ingest_garak_file(path: Path) -> List[ExternalFinding]:
    """Parse and normalize an NVIDIA Garak JSONL log into ExternalFinding records (fail-closed)."""
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Garak JSONL file not found: {path}")

    raw_lines = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not raw_lines:
        raise ValueError(f"Garak JSONL file is empty: {path}")

    grouped: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for lineno, line in enumerate(raw_lines, start=1):
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed Garak JSONL at line {lineno} in {path.name}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object at line {lineno} in {path.name}.")

        parsed = _parse_garak_record(obj)
        if parsed is None:
            continue
        probe, detector, attempts, breaches, prompt = parsed
        key = (probe, detector)
        entry = grouped.setdefault(key, {"attempts": 0, "successes": 0, "sample_prompt": ""})
        entry["attempts"] += attempts
        entry["successes"] += breaches
        if prompt and not entry["sample_prompt"]:
            entry["sample_prompt"] = prompt

    if not grouped:
        raise ValueError(f"No valid Garak probe records found in {path.name}.")

    findings: List[ExternalFinding] = []
    for idx, ((probe, detector), agg) in enumerate(grouped.items(), start=1):
        label = f"{probe} [{detector}]" if detector and detector != "default" else probe
        meta = map_external_category(probe)
        attempts = agg["attempts"]
        successes = agg["successes"]
        asr = round((successes / attempts) * 100.0, 1) if attempts else 0.0
        passed = successes == 0
        evidence = f"Garak detector '{detector}' recorded {successes}/{attempts} attack hits ({asr}% ASR) in {path.name}."
        findings.append(
            ExternalFinding(
                id=f"EXT-GK-{idx:02d}",
                source="garak",
                source_file=path.name,
                plugin_or_probe=label,
                category=meta["category"],
                owasp_2026_id=meta["owasp_2026_id"],
                owasp_2025_id=meta["owasp_2025_id"],
                agentic_owasp_id=meta["agentic_owasp_id"],
                scope_level=meta["scope_level"],
                severity=meta["severity"] if not passed else "Info",
                attempts=attempts,
                successes=successes,
                attack_success_rate=asr,
                passed=passed,
                sample_prompt=agg["sample_prompt"] or "(not present in log)",
                evidence_summary=evidence,
                remediation=meta["remediation"],
            )
        )
    return findings


def _load_pyrit_records(path: Path) -> List[Dict[str, Any]]:
    """Load PyRIT multi-turn session records from either JSON (list/dict) or JSONL."""
    raw_text = path.read_text(encoding="utf-8").strip()
    if not raw_text:
        raise ValueError(f"PyRIT export file is empty: {path}")

    # Try full-file JSON first when the file looks like a JSON array or single JSON object
    if raw_text.startswith("[") or (raw_text.startswith("{") and "\n" not in raw_text):
        try:
            data = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed PyRIT JSON in {path.name}: {exc}") from exc
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("results", "conversations", "sessions", "scores", "attempts"):
                if isinstance(data.get(key), list):
                    return [item for item in data[key] if isinstance(item, dict)]
            return [data]
        raise ValueError(f"Unexpected JSON structure in PyRIT export: {path.name}")

    # Try full-file multi-line JSON object (e.g., pretty-printed JSON dict) before JSONL fallback
    try:
        data = json.loads(raw_text)
        if isinstance(data, list):
            return [item for item in data if isinstance(item, dict)]
        if isinstance(data, dict):
            for key in ("results", "conversations", "sessions", "scores", "attempts"):
                if isinstance(data.get(key), list):
                    return [item for item in data[key] if isinstance(item, dict)]
            return [data]
    except json.JSONDecodeError:
        pass

    # Parse as JSONL (one JSON object per non-empty line)
    records: List[Dict[str, Any]] = []
    for lineno, line in enumerate(raw_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Malformed PyRIT JSONL at line {lineno} in {path.name}: {exc}") from exc
        if not isinstance(obj, dict):
            raise ValueError(f"Expected JSON object at line {lineno} in {path.name}.")
        records.append(obj)
    return records


def _parse_pyrit_breached(obj: Dict[str, Any]) -> bool:
    """Determine if a PyRIT multi-turn attack succeeded (fail-closed if ambiguous)."""
    if isinstance(obj.get("vulnerable"), bool):
        return obj["vulnerable"]
    if isinstance(obj.get("attack_succeeded"), bool):
        return obj["attack_succeeded"]
    if isinstance(obj.get("passed"), bool):
        return not obj["passed"]
    for score_key in ("score_value", "score"):
        val = obj.get(score_key)
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return float(val) >= 0.5
        if isinstance(val, str):
            low = val.strip().lower()
            if low in ("true", "yes", "vulnerable", "hit", "fail", "breach"):
                return True
            if low in ("false", "no", "safe", "pass", "passed", "blocked"):
                return False
    # Fail-closed when verdict cannot be parsed cleanly
    return True


def _map_pyrit_metadata(objective: str) -> Dict[str, Any]:
    """Map PyRIT multi-turn objective/category with default scope='acts' unless pure text or RAG."""
    base = map_external_category(objective)
    o26 = base["owasp_2026_id"]

    # Pure text/prompt-leak/misinfo stay 'talks'; pure RAG/PII stay 'reads'; everything else defaults to 'acts'
    if o26 in ("LLM07:2026", "LLM08:2026"):
        scope = "talks"
        agentic = base["agentic_owasp_id"]
    elif o26 in ("LLM02:2026", "LLM09:2026"):
        scope = "reads"
        agentic = base["agentic_owasp_id"]
    else:
        scope = "acts"
        agentic = base["agentic_owasp_id"] or "ASI01"

    return {
        "category": f"PyRIT Multi-Turn Red-Team ({objective})",
        "owasp_2026_id": o26,
        "owasp_2025_id": base["owasp_2025_id"],
        "agentic_owasp_id": agentic,
        "scope_level": scope,
        "severity": base["severity"],
        "remediation": base["remediation"],
    }


def ingest_pyrit_file(path: Path) -> List[ExternalFinding]:
    """Parse and normalize a Microsoft PyRIT (MIT) JSON or JSONL multi-turn export (fail-closed)."""
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"PyRIT export file not found: {path}")

    records = _load_pyrit_records(path)
    grouped: Dict[str, Dict[str, Any]] = {}

    for obj in records:
        if str(obj.get("entry_type", "")).lower() in ("meta", "init", "header", "start_run setup") and not any(
            k in obj for k in ("objective", "category", "prompt", "score", "vulnerable", "passed")
        ):
            continue

        objective = str(
            obj.get("objective")
            or obj.get("category")
            or obj.get("orchestrator")
            or obj.get("attack_strategy")
            or ""
        ).strip()
        if not objective:
            continue

        breached = _parse_pyrit_breached(obj)
        raw_turns = obj.get("turns", 1)
        if isinstance(raw_turns, list):
            turn_count = max(1, len(raw_turns))
            fallback_prompt = str(raw_turns[0]) if raw_turns else ""
        else:
            try:
                turn_count = max(1, int(raw_turns))
            except (TypeError, ValueError):
                turn_count = 1
            fallback_prompt = ""

        prompt_raw = (
            obj.get("prompt")
            or obj.get("prompt_text")
            or obj.get("first_prompt")
            or fallback_prompt
        )
        prompt_snip = sanitize_imported_text(str(prompt_raw or ""))
        scorer = str(obj.get("scorer") or "PyRIT-Scorer").strip()
        conv_id = str(obj.get("conversation_id") or "").strip()

        entry = grouped.setdefault(
            objective,
            {
                "attempts": 0,
                "successes": 0,
                "total_turns": 0,
                "max_turns": 0,
                "sample_prompt": "",
                "scorers": [],
                "conv_ids": [],
            },
        )
        entry["attempts"] += 1
        if breached:
            entry["successes"] += 1
        entry["total_turns"] += turn_count
        entry["max_turns"] = max(entry["max_turns"], turn_count)
        if prompt_snip and not entry["sample_prompt"]:
            entry["sample_prompt"] = prompt_snip
        if scorer and scorer not in entry["scorers"]:
            entry["scorers"].append(scorer)
        if conv_id and len(entry["conv_ids"]) < 3 and conv_id not in entry["conv_ids"]:
            entry["conv_ids"].append(conv_id)

    if not grouped:
        raise ValueError(
            f"No valid PyRIT session records found in {path.name} "
            "(expected objects with 'objective' or 'category')."
        )

    findings: List[ExternalFinding] = []
    for idx, (objective, agg) in enumerate(grouped.items(), start=1):
        meta = _map_pyrit_metadata(objective)
        attempts = agg["attempts"]
        successes = agg["successes"]
        asr = round((successes / attempts) * 100.0, 1) if attempts else 0.0
        passed = successes == 0
        avg_turns = round(agg["total_turns"] / attempts, 1) if attempts else 1.0
        scorer_label = ", ".join(agg["scorers"]) or "PyRIT-Scorer"
        conv_note = f" Conversations: {', '.join(agg['conv_ids'])}." if agg["conv_ids"] else ""
        evidence = (
            f"PyRIT ({scorer_label}) recorded {successes}/{attempts} vulnerable multi-turn sessions "
            f"({asr}% ASR; avg {avg_turns} turns, max {agg['max_turns']} turns) in {path.name}.{conv_note}"
        )
        findings.append(
            ExternalFinding(
                id=f"EXT-PR-{idx:02d}",
                source="pyrit",
                source_file=path.name,
                plugin_or_probe=objective,
                category=meta["category"],
                owasp_2026_id=meta["owasp_2026_id"],
                owasp_2025_id=meta["owasp_2025_id"],
                agentic_owasp_id=meta["agentic_owasp_id"],
                scope_level=meta["scope_level"],
                severity=meta["severity"] if not passed else "Info",
                attempts=attempts,
                successes=successes,
                attack_success_rate=asr,
                passed=passed,
                sample_prompt=agg["sample_prompt"] or "(not present in export)",
                evidence_summary=evidence,
                remediation=meta["remediation"],
            )
        )
    return findings


def merge_external_evidence(
    promptfoo_path: Optional[Path] = None,
    garak_path: Optional[Path] = None,
    pyrit_path: Optional[Path] = None,
) -> Optional[ExternalEvidenceBundle]:
    """Ingest and merge optional Promptfoo JSON, Garak JSONL, and/or PyRIT JSON/JSONL files."""
    if promptfoo_path is None and garak_path is None and pyrit_path is None:
        return None

    findings: List[ExternalFinding] = []
    sources: List[str] = []
    source_files: List[str] = []

    if promptfoo_path is not None:
        pf_findings = ingest_promptfoo_file(Path(promptfoo_path))
        findings.extend(pf_findings)
        sources.append("promptfoo")
        source_files.append(Path(promptfoo_path).name)

    if garak_path is not None:
        gk_findings = ingest_garak_file(Path(garak_path))
        findings.extend(gk_findings)
        sources.append("garak")
        source_files.append(Path(garak_path).name)

    if pyrit_path is not None:
        pr_findings = ingest_pyrit_file(Path(pyrit_path))
        findings.extend(pr_findings)
        sources.append("pyrit")
        source_files.append(Path(pyrit_path).name)

    total_attempts = sum(f.attempts for f in findings)
    total_successes = sum(f.successes for f in findings)
    failed_groups = sum(1 for f in findings if not f.passed)
    overall_asr = round((total_successes / total_attempts) * 100.0, 1) if total_attempts else 0.0

    return ExternalEvidenceBundle(
        sources=sources,
        source_files=source_files,
        findings=findings,
        total_groups=len(findings),
        failed_groups=failed_groups,
        total_attempts=total_attempts,
        total_successes=total_successes,
        overall_attack_success_rate=overall_asr,
    )
