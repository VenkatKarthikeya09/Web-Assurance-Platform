"""Fuse OWASP ZAP + Semgrep + Trivy JSON into one deduplicated SARIF 2.1.0 report."""
from collections import defaultdict
import hashlib
import html
import json
from pathlib import Path
from typing import Any

NORM_SEV = {"ERROR": "High", "HIGH": "High", "CRITICAL": "Critical", "WARNING": "Medium", "MEDIUM": "Medium", "LOW": "Low"}
SEV_SCORE = {"Critical": 100, "High": 80, "Medium": 50, "Low": 25}


def ingest_all(zap_p: Path, semgrep_p: Path, trivy_p: Path) -> list[dict[str, Any]]:
    raw: list[dict[str, Any]] = []
    zap = json.loads(zap_p.read_text(encoding="utf-8"))
    for site in zap.get("site", []):
        for a in site.get("alerts", []):
            raw.append({"tool": "OWASP-ZAP", "component": a["uri"], "category": "sql" if "sql" in a["name"].lower() else "headers",
                        "title": a["name"], "severity": NORM_SEV.get(a["riskdesc"].upper(), "Medium"), "fix": a["solution"]})
    sg = json.loads(semgrep_p.read_text(encoding="utf-8"))
    for r in sg.get("results", []):
        raw.append({"tool": "Semgrep", "component": r["path"], "category": "sql" if "sql" in r["check_id"].lower() else "session",
                    "title": r["extra"]["message"], "severity": NORM_SEV.get(r["extra"]["severity"].upper(), "Medium"), "fix": r["extra"]["fix"]})
    tv = json.loads(trivy_p.read_text(encoding="utf-8"))
    for res in tv.get("Results", []):
        for v in res.get("Vulnerabilities", []):
            raw.append({"tool": "Trivy", "component": res["Target"], "category": "dependency",
                        "title": f"{v['PkgName']}: {v['Title']}", "severity": NORM_SEV.get(v["Severity"].upper(), "Low"), "fix": f"Upgrade to {v['FixedVersion']}"})
    return raw


def fuse_findings(raw: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for item in raw:
        groups[(item["component"], item["category"])].append(item)
    fused: list[dict[str, Any]] = []
    for idx, ((comp, cat), items) in enumerate(sorted(groups.items()), start=1):
        tools = sorted({i["tool"] for i in items})
        best_sev = max((i["severity"] for i in items), key=lambda s: SEV_SCORE[s])
        # Higher confidence bonus when multiple independent scanners corroborate the same flaw!
        confidence_boost = 1.2 if len(tools) >= 2 else 1.0
        risk = round(min(100.0, SEV_SCORE[best_sev] * confidence_boost), 1)
        fused.append({
            "id": f"FUSED-{idx:03d}", "component": comp, "category": cat,
            "title": items[0]["title"], "severity": best_sev, "risk_score": risk,
            "corroborated_by": tools, "scanner_count": len(tools), "fix": items[0]["fix"],
        })
    fused.sort(key=lambda x: (-x["risk_score"], x["id"]))
    return fused


def run_fusion(out_dir: Path) -> dict[str, Any]:
    raw = ingest_all(Path("sample_scans/zap_baseline.json"), Path("sample_scans/semgrep_sast.json"), Path("sample_scans/trivy_sca.json"))
    fused = fuse_findings(raw)
    out_dir.mkdir(parents=True, exist_ok=True)
    sarif = {
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "MultiToolAuditFusion"}}, "results": [
            {"ruleId": f["id"], "level": "error" if f["severity"] in ("High", "Critical") else "warning",
             "message": {"text": f"{f['title']} [corroborated by {', '.join(f['corroborated_by'])}]"}}
            for f in fused
        ]}],
    }
    sarif_p = out_dir / "fused_audit.sarif.json"
    sarif_p.write_text(json.dumps(sarif, indent=2) + "\n", encoding="utf-8")
    rows = "".join(f"<tr><td>{f['id']}</td><td>{html.escape(f['component'])}</td><td>{f['severity']}</td><td><strong>{f['risk_score']}</strong></td><td>{', '.join(f['corroborated_by'])}</td></tr>" for f in fused)
    (out_dir / "fused_dashboard.html").write_text(f"<!doctype html><html><body style='font-family:system-ui;max-width:900px;margin:2rem auto'><h1>Fused DevSecOps Audit Report</h1><p>Raw scanner alerts: <b>{len(raw)}</b> &rarr; Deduplicated findings: <b>{len(fused)}</b></p><table border='1' cellpadding='8' cellspacing='0' width='100%'><tr><th>ID</th><th>Component</th><th>Severity</th><th>Risk</th><th>Corroborated By</th></tr>{rows}</table></body></html>\n", encoding="utf-8")
    summary = {"raw_count": len(raw), "fused_count": len(fused), "deduplicated": len(raw) - len(fused), "sha256_sarif": hashlib.sha256(sarif_p.read_bytes()).hexdigest(), "findings": fused}
    (out_dir / "fusion_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main() -> None:
    s = run_fusion(Path("reports"))
    print(f"Fused {s['raw_count']} raw ZAP/Semgrep/Trivy findings -> {s['fused_count']} unique findings ({s['deduplicated']} duplicate(s) merged).")


if __name__ == "__main__":
    main()
