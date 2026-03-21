"""Report refiner — filters false positives and enriches findings via Codex.

Token optimization: only medium/low confidence findings are sent to Codex.
High confidence findings are passed through as-is.
"""

import json
import logging
import os
import time
from typing import Any, Dict, List, Tuple

from ai.codex_client import ask_codex_json

logger = logging.getLogger("ai.report_refiner")

# ── Confidence thresholds ────────────────────────────────────────────

HIGH_CONFIDENCE_THRESHOLD = 70  # >= 70 is HIGH → bypass AI


def _effective_confidence(finding: Dict) -> float:
    """Return the best available confidence score for a finding."""
    adj = finding.get("adjusted_confidence")
    if adj is not None:
        return float(adj)
    return float(finding.get("confidence", 0))


# ── Prompt construction ──────────────────────────────────────────────

def _build_analysis_prompt(finding: Dict) -> str:
    """Build the Codex prompt for a single finding."""
    snippet = finding.get("code_snippet", "")
    if len(snippet) > 400:
        snippet = snippet[:400] + " …"

    return (
        "You are a senior application security engineer.\n"
        "Analyze the following SAST finding and respond with ONLY valid JSON.\n\n"
        f"Rule: {finding.get('rule_id', 'unknown')}\n"
        f"Title: {finding.get('rule_title', finding.get('vulnerability_type', ''))}\n"
        f"File: {finding.get('file_name', '')}\n"
        f"Line: {finding.get('line', '?')}\n"
        f"Severity: {finding.get('severity', 'unknown')}\n"
        f"Confidence: {_effective_confidence(finding):.0f}\n\n"
        f"Code:\n```\n{snippet}\n```\n\n"
        "Decide if this is a real vulnerability or a false positive.\n\n"
        "Respond with exactly this JSON structure:\n"
        "{\n"
        '  "verdict": "true_positive" | "false_positive" | "needs_review",\n'
        '  "reason": "one-line explanation",\n'
        '  "suggested_fix": "short remediation advice (empty string if false_positive)"\n'
        "}"
    )


# ── Single-finding analysis ──────────────────────────────────────────

def _analyze_finding(finding: Dict) -> Dict:
    """Send one finding to Codex and return the enriched result.

    Returns a dict with keys: ai_verdict, reason, suggested_fix.
    Falls back to 'needs_review' if Codex is unavailable.
    """
    prompt = _build_analysis_prompt(finding)
    response = ask_codex_json(prompt)

    if response and "verdict" in response:
        verdict = response["verdict"]
        if verdict not in ("true_positive", "false_positive", "needs_review"):
            verdict = "needs_review"
        return {
            "ai_verdict": verdict,
            "reason": str(response.get("reason", "")),
            "suggested_fix": str(response.get("suggested_fix", "")),
        }

    # Fallback when Codex is unreachable
    return {
        "ai_verdict": "needs_review",
        "reason": "AI analysis unavailable — manual review recommended",
        "suggested_fix": "",
    }


# ── Batch refinement ─────────────────────────────────────────────────

def refine_findings(
    findings: List[Dict],
    json_output: bool = False,
) -> Tuple[List[Dict], Dict[str, int]]:
    """Refine a list of scan findings through Codex.

    High-confidence findings bypass AI.
    Medium/low confidence findings are analyzed by Codex.
    False positives are removed from the returned list.

    Returns:
        (refined_findings, stats)
        stats keys: total, ai_analyzed, false_positives_removed,
                    true_positives, needs_review, high_confidence_bypass
    """
    stats = {
        "total": len(findings),
        "ai_analyzed": 0,
        "false_positives_removed": 0,
        "true_positives": 0,
        "needs_review": 0,
        "high_confidence_bypass": 0,
    }

    refined: List[Dict] = []

    for finding in findings:
        conf = _effective_confidence(finding)

        # High confidence → bypass AI, pass through as true_positive
        if conf >= HIGH_CONFIDENCE_THRESHOLD:
            enriched = {**finding}
            enriched["ai_verdict"] = "true_positive"
            enriched["reason"] = "High confidence — AI bypass"
            enriched["suggested_fix"] = finding.get("remediation", "")
            refined.append(enriched)
            stats["high_confidence_bypass"] += 1
            stats["true_positives"] += 1
            continue

        # Medium/low confidence → send to Codex
        if not json_output:
            rule = finding.get("rule_id", "?")
            fname = finding.get("file_name", "?")
            print(f"    Analyzing {rule} in {fname} …", flush=True)

        stats["ai_analyzed"] += 1
        ai_result = _analyze_finding(finding)

        enriched = {**finding}
        enriched["ai_verdict"] = ai_result["ai_verdict"]
        enriched["reason"] = ai_result["reason"]
        enriched["suggested_fix"] = ai_result["suggested_fix"]

        if ai_result["ai_verdict"] == "false_positive":
            stats["false_positives_removed"] += 1
            # Do NOT include in refined list
            continue

        if ai_result["ai_verdict"] == "needs_review":
            stats["needs_review"] += 1
        else:
            stats["true_positives"] += 1

        refined.append(enriched)

    return refined, stats


# ── AI report writer ─────────────────────────────────────────────────

def write_ai_report(
    refined_findings: List[Dict],
    stats: Dict[str, int],
    output_path: str,
    scan_target: str,
    files_scanned: int,
    elapsed_sec: float,
) -> str:
    """Write the AI-refined report to disk.

    Returns absolute path of the written report.
    """
    from collections import Counter

    severity_counts = Counter(
        f.get("severity", "info").lower() for f in refined_findings
    )

    report: Dict[str, Any] = {
        "version": "1.0.0",
        "tool": "SecureAI Code Analyzer — AI Refined",
        "scan": {
            "target": os.path.abspath(scan_target),
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files_scanned": files_scanned,
            "ai_refinement": True,
        },
        "ai_summary": {
            "total_raw_findings": stats["total"],
            "ai_analyzed": stats["ai_analyzed"],
            "high_confidence_bypass": stats["high_confidence_bypass"],
            "false_positives_removed": stats["false_positives_removed"],
            "final_findings": len(refined_findings),
            "true_positives": stats["true_positives"],
            "needs_review": stats["needs_review"],
        },
        "summary": {
            "total_findings": len(refined_findings),
            "critical": severity_counts.get("critical", 0),
            "high": severity_counts.get("high", 0),
            "medium": severity_counts.get("medium", 0),
            "low": severity_counts.get("low", 0),
            "info": severity_counts.get("info", 0),
        },
        "findings": [
            {
                "rule": f.get("rule_id", ""),
                "rule_title": f.get("rule_title", f.get("vulnerability_type", "")),
                "file": f.get("file_name", ""),
                "line": f.get("line", 0),
                "severity": f.get("severity", "info"),
                "confidence": _effective_confidence(f),
                "ai_verdict": f.get("ai_verdict", "needs_review"),
                "reason": f.get("reason", ""),
                "suggested_fix": f.get("suggested_fix", ""),
                "code_snippet": f.get("code_snippet", "")[:300],
            }
            for f in refined_findings
        ],
    }

    abs_path = os.path.abspath(output_path)
    with open(abs_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, default=str)

    return abs_path
