"""Verdict engine — generates final security risk assessment via Codex.

Analyzes refined findings and produces a project-level risk verdict.
"""

import logging
from typing import Dict, List, Optional

from ai.codex_client import ask_codex

logger = logging.getLogger("ai.verdict_engine")

# ── Risk classification ──────────────────────────────────────────────

SEVERITY_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1, "info": 0}


def _calculate_heuristic_risk(findings: List[Dict]) -> str:
    """Fallback risk level based on severity distribution."""
    score = sum(
        SEVERITY_WEIGHT.get(f.get("severity", "info"), 0)
        for f in findings
    )
    if score == 0:
        return "Clean"
    if score <= 5:
        return "Low"
    if score <= 20:
        return "Medium"
    if score <= 50:
        return "High"
    return "Critical"


def _collect_vuln_types(findings: List[Dict]) -> List[str]:
    """Deduplicate vulnerability types from findings."""
    seen = set()
    types = []
    for f in findings:
        vtype = f.get("rule_title", f.get("vulnerability_type", f.get("rule_id", "")))
        if vtype and vtype not in seen:
            seen.add(vtype)
            types.append(vtype)
    return types


# ── Codex-powered verdict ────────────────────────────────────────────

def _build_verdict_prompt(findings: List[Dict], stats: Dict[str, int]) -> str:
    """Build a prompt for Codex to generate the final security verdict."""
    vuln_types = _collect_vuln_types(findings)
    severity_summary = {}
    for f in findings:
        sev = f.get("severity", "info")
        severity_summary[sev] = severity_summary.get(sev, 0) + 1

    findings_desc = "\n".join(
        f"  - [{f.get('severity', '?').upper()}] {f.get('rule_id', '?')}: "
        f"{f.get('rule_title', f.get('vulnerability_type', ''))}"
        f" in {f.get('file_name', '?')}:{f.get('line', '?')}"
        for f in findings[:30]  # Limit to 30 findings for token efficiency
    )

    return (
        "You are a senior application security architect.\n"
        "Based on the following SAST scan results, provide a short project "
        "security verdict.\n\n"
        f"Total raw findings: {stats.get('total', '?')}\n"
        f"False positives removed by AI: {stats.get('false_positives_removed', 0)}\n"
        f"Remaining findings: {len(findings)}\n"
        f"Severity breakdown: {severity_summary}\n\n"
        f"Findings:\n{findings_desc}\n\n"
        "Respond in plain text with this format:\n"
        "Risk Level: <Critical|High|Medium|Low|Clean>\n\n"
        "Main vulnerabilities:\n"
        "* <type1>\n"
        "* <type2>\n\n"
        "Recommended action:\n"
        "<one sentence>\n"
    )


def generate_verdict(
    findings: List[Dict],
    stats: Dict[str, int],
) -> Dict[str, object]:
    """Generate the final security verdict.

    Returns dict with keys: risk_level, vulnerabilities, recommendation, raw_text.
    """
    # Always compute heuristic as fallback
    heuristic_risk = _calculate_heuristic_risk(findings)
    vuln_types = _collect_vuln_types(findings)

    if not findings:
        return {
            "risk_level": "Clean",
            "vulnerabilities": [],
            "recommendation": "No vulnerabilities detected.",
            "raw_text": "Project Risk Level: Clean\nNo vulnerabilities detected.",
        }

    # Ask Codex for a refined verdict
    prompt = _build_verdict_prompt(findings, stats)
    raw = ask_codex(prompt)

    if raw:
        # Parse the risk level from Codex response
        risk_level = heuristic_risk  # default
        for line in raw.splitlines():
            stripped = line.strip()
            if stripped.lower().startswith("risk level:"):
                level = stripped.split(":", 1)[1].strip()
                # Normalize
                for canonical in ("Critical", "High", "Medium", "Low", "Clean"):
                    if canonical.lower() in level.lower():
                        risk_level = canonical
                        break
                break

        return {
            "risk_level": risk_level,
            "vulnerabilities": vuln_types,
            "recommendation": _extract_recommendation(raw),
            "raw_text": raw,
        }

    # Fallback — no Codex available
    rec = (
        "Fix critical and high severity issues first."
        if heuristic_risk in ("Critical", "High")
        else "Review and address identified findings."
    )
    return {
        "risk_level": heuristic_risk,
        "vulnerabilities": vuln_types,
        "recommendation": rec,
        "raw_text": "",
    }


def _extract_recommendation(text: str) -> str:
    """Extract the recommendation line from Codex verdict text."""
    capture = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("recommended action"):
            capture = True
            continue
        if capture and stripped:
            return stripped
    return "Review and address identified findings."


# ── CLI output formatting ────────────────────────────────────────────

def print_verdict(verdict: Dict, stats: Dict[str, int]) -> None:
    """Print the AI verdict to the terminal."""
    print()
    print("  ╔══════════════════════════════════════════════╗")
    print("  ║          AI Security Verdict                 ║")
    print("  ╠══════════════════════════════════════════════╣")
    print(f"  ║  Risk Level: {verdict['risk_level']:<33}║")
    print("  ╠══════════════════════════════════════════════╣")
    print(f"  ║  Raw findings:           {stats.get('total', 0):<20}║")
    print(f"  ║  False positives removed: {stats.get('false_positives_removed', 0):<20}║")
    tp = stats.get("true_positives", 0)
    nr = stats.get("needs_review", 0)
    print(f"  ║  True vulnerabilities:    {tp:<20}║")
    print(f"  ║  Needs review:            {nr:<20}║")
    print(f"  ║  Final findings:          {tp + nr:<20}║")
    print("  ╠══════════════════════════════════════════════╣")

    vulns = verdict.get("vulnerabilities", [])
    if vulns:
        print("  ║  Main vulnerabilities:                       ║")
        for v in vulns[:8]:
            label = v[:40]
            print(f"  ║    * {label:<41}║")

    print("  ╠══════════════════════════════════════════════╣")
    rec = verdict.get("recommendation", "")[:42]
    print(f"  ║  {rec:<44}║")
    print("  ╚══════════════════════════════════════════════╝")
    print()
