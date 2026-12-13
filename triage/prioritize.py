#!/usr/bin/env python3
"""
PayFlow DevSecOps — Automated SCA Risk Triage Engine (P0 to P4)
Comparison: Enriched Mock Dataset vs. Real Trivy SCA Output

Objectives (Track 6):
1. Load the 12 enriched mock vulnerabilities from `triage/vuln_export.json`.
2. Parse your real Trivy SCA output (`triage/trivy_initial_report.json` generated via
   `trivy fs --format json --output triage/trivy_initial_report.json .`,
   or the SARIF file `triage/trivy_initial_report.sarif`).
3. Compute the risk score for every finding from both sources:
   Score = Asset_Context (1..3) * CVSS_Severity (1..3) * Real_Exploitability (0..3)
4. Classify each finding from P0 to P4 with its target SLA:
   - P0 (Score >= 18)  -> SLA < 24 Hours
   - P1 (Score 12..17) -> SLA 7 Days
   - P2 (Score 6..11)  -> SLA 30 Days
   - P3 (Score 2..5)   -> SLA 90 Days
   - P4 (Score 0..1)   -> Closed (False Positive / Unreachable)
5. Generate the comparative Markdown report `triage/report_p0_p4.md` containing:
   - Priority distribution comparison (Enriched Mock vs. Real Trivy SCA);
   - Ranked table for the Mock dataset (`vuln_export.json`);
   - Ranked table for your real Trivy SCA export.
"""

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

ASSET_CONTEXT_SCORES = {
    "INTERNET_FACING_CRITICAL": 3,
    "INTERNAL_SENSITIVE": 2,
    "INTERNAL_BATCH": 1,
}

SEVERITY_SCORES = {
    "CRITICAL": 3,
    "HIGH": 2,
    "MEDIUM": 1,
    "LOW": 1,
}

EXPLOITABILITY_SCORES = {
    "CISA_KEV_EXPLOITED": 3,
    "PUBLIC_POC": 2,
    "NO_KNOWN_EXPLOIT": 1,
    "UNREACHABLE": 0,
}

# Bareme du sujet : (score minimal, priorite, SLA, action), du plus urgent au moins urgent
PRIORITIES = [
    (18, "P0", "< 24h", "Corriger immédiatement"),
    (12, "P1", "7 jours", "Corriger dans la semaine"),
    (6, "P2", "30 jours", "Planifier la correction"),
    (2, "P3", "90 jours", "Corriger à la prochaine mise à jour"),
    (0, "P4", "Clôturé", "Aucune action : risque négligeable"),
]

BASE_DIR = Path(__file__).parent
MOCK_INPUT_FILE = BASE_DIR / "vuln_export.json"
TRIVY_JSON_FILE = BASE_DIR / "trivy_initial_report.json"
TRIVY_SARIF_FILE = BASE_DIR / "trivy_initial_report.sarif"
OUTPUT_REPORT = BASE_DIR / "report_p0_p4.md"


def load_mock_vulnerabilities(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        return json.load(f)


def cvss_v3_score(vuln: Dict[str, Any]) -> Optional[float]:
    """Score CVSS v3 d'une CVE Trivy : NVD en priorite (reference commune), sinon une autre source."""
    sources = vuln.get("CVSS") or {}
    for name in ["nvd", *sorted(sources)]:
        score = sources.get(name, {}).get("V3Score")
        if score is not None:
            return float(score)
    return None


def parse_trivy_json(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    for result in report.get("Results") or []:
        # Trivy omet la cle "Vulnerabilities" quand une cible est saine
        for vuln in result.get("Vulnerabilities") or []:
            findings.append({
                "cve_id": vuln["VulnerabilityID"],
                "package": vuln["PkgName"],
                "installed_version": vuln["InstalledVersion"],
                "severity": vuln["Severity"],
                "cvss_score": cvss_v3_score(vuln),
            })
    return findings


def parse_trivy_sarif(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    findings = []
    for run in report.get("runs") or []:
        rules = {rule["id"]: rule for rule in run["tool"]["driver"].get("rules") or []}
        for result in run.get("results") or []:
            props = rules[result["ruleId"]]["properties"]
            # SARIF n'a pas de champ paquet : Trivy l'ecrit dans le message ("Package: jinja2")
            lines = result["message"]["text"].splitlines()
            fields = dict(line.split(": ", 1) for line in lines if ": " in line)
            score = props.get("security-severity")
            findings.append({
                "cve_id": result["ruleId"],
                "package": fields.get("Package", "inconnu"),
                "installed_version": fields.get("Installed Version", "inconnue"),
                "severity": next((tag for tag in props["tags"] if tag in SEVERITY_SCORES), "UNKNOWN"),
                "cvss_score": float(score) if score is not None else None,
            })
    return findings


def parse_trivy_report(
    trivy_json_path: Path,
    trivy_sarif_path: Path,
    default_asset: str = "payflow-insecure-api",
    default_context: str = "INTERNET_FACING_CRITICAL",
) -> List[Dict[str, Any]]:
    """Lit le rapport Trivy (JSON, sinon SARIF) et le ramene au format de vuln_export.json."""
    if trivy_json_path.exists():
        findings = parse_trivy_json(json.loads(trivy_json_path.read_text(encoding="utf-8")))
    elif trivy_sarif_path.exists():
        findings = parse_trivy_sarif(json.loads(trivy_sarif_path.read_text(encoding="utf-8")))
    else:
        # Sans rapport on s'arrete : "0 vulnerabilite" serait un faux vert
        raise FileNotFoundError(f"Aucun rapport Trivy : {trivy_json_path} ou {trivy_sarif_path}")

    # Trivy ne connait ni l'exposition de l'actif ni l'exploitation reelle : valeurs par defaut
    return [
        {
            **finding,
            "asset_name": default_asset,
            "asset_context": default_context,
            "exploitability": "NO_KNOWN_EXPLOIT",
        }
        for finding in findings
    ]


def lookup(table: Dict[str, int], vuln: Dict[str, Any], field: str) -> int:
    """Une valeur inconnue arrete le script : la deviner fausserait la priorite."""
    value = vuln[field]
    if value not in table:
        raise ValueError(f"{vuln['cve_id']} : {field} inconnu ({value}), attendu : {list(table)}")
    return table[value]


def evaluate_vulnerability(vuln: Dict[str, Any]) -> Dict[str, Any]:
    """Score = contexte x severite x exploitabilite, puis priorite, SLA et action."""
    ctx_score = lookup(ASSET_CONTEXT_SCORES, vuln, "asset_context")
    sev_score = lookup(SEVERITY_SCORES, vuln, "severity")
    exp_score = lookup(EXPLOITABILITY_SCORES, vuln, "exploitability")
    score = ctx_score * sev_score * exp_score

    # Premier seuil atteint, en partant du plus urgent
    priority, sla, action = next(rest for minimum, *rest in PRIORITIES if score >= minimum)
    if exp_score == 0:
        # Inatteignable aujourd'hui seulement : un changement de code peut rouvrir le risque
        action = "Aucune action : inatteignable. À réévaluer si le code utilise la fonction vulnérable"

    return {
        **vuln,
        "ctx_score": ctx_score,
        "sev_score": sev_score,
        "exp_score": exp_score,
        "score": score,
        "priority": priority,
        "sla": sla,
        "action": action,
    }


def generate_markdown_report(
    mock_results: List[Dict[str, Any]],
    trivy_results: List[Dict[str, Any]],
    output_path: Path,
) -> None:
    """
    TODO:
    Generate `triage/report_p0_p4.md` containing 3 sections:
    1. Comparative Summary (P0, P1, P2, P3, P4 counts: Enriched Mock vs. Real Trivy SCA).
    2. Detailed Ranking — Enriched Mock Dataset (`vuln_export.json`) sorted by descending score.
    3. Detailed Ranking — Real Trivy SCA Output (`payflow-insecure-api`) sorted by descending score.
    """
    raise NotImplementedError("Implement generate_markdown_report() for Track 6!")


def main() -> None:
    mock_raw = load_mock_vulnerabilities(MOCK_INPUT_FILE)
    mock_results = [evaluate_vulnerability(v) for v in mock_raw]
    mock_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    trivy_raw = parse_trivy_report(TRIVY_JSON_FILE, TRIVY_SARIF_FILE)
    trivy_results = [evaluate_vulnerability(v) for v in trivy_raw]
    trivy_results.sort(key=lambda r: (r["score"], r.get("cvss_score", 0)), reverse=True)

    print(f"\n[Mock]  {len(mock_results)} vulnerabilities triaged.")
    print(f"[Trivy] {len(trivy_results)} real SCA vulnerabilities triaged.")

    generate_markdown_report(mock_results, trivy_results, OUTPUT_REPORT)
    print(f"\nComparative report generated successfully: {OUTPUT_REPORT}")


if __name__ == "__main__":
    main()
