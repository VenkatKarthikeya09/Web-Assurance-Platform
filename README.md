# web-assurance-platform

Whenever a team runs OWASP ZAP, Semgrep, and Trivy on the same repo, half the work is just cleaning up duplicate findings across three totally different JSON formats. This tool takes sample outputs from all three, merges overlapping issues on the same component/category, and writes one clean SARIF 2.1.0 report you can inspect or wire into GitHub Code Scanning.

When two independent scanners (say, Semgrep and ZAP) agree on the same file, the fusion engine bumps the risk score by 1.2x so those land near the top of the list instead of getting buried under noise.

## Layout

- `src/assurance.py` — exact-hostname scope checker and SARIF formatting helper.
- `src/fusion_engine.py` — reads `sample_scans/zap_baseline.json`, `semgrep_sast.json`, and `trivy_sca.json`, deduplicates them, escapes dynamic text before generating HTML, and outputs:
  - `reports/fused_audit.sarif.json`
  - `reports/fused_dashboard.html`
  - `reports/fusion_summary.json` (includes a SHA-256 hash of the SARIF file)
- `companions/java_validator/` — simple Java 17+ CLI check (`AuditLedgerValidator.java`) to verify SHA-256 digests of exported reports.
- `docs/` — assessment workflow notes and a short threat model.

## Running it

No third-party Python packages needed (Python 3.10+).

Ubuntu / Linux:
```bash
python3 -m src.fusion_engine
python3 -m unittest discover -s tests -v
```

Windows (PowerShell):
```powershell
py -3 -m src.fusion_engine
py -3 -m unittest discover -s tests -v
```

## Scope disclaimer

All scan JSON files in this repo use made-up staging data (`*.example.invalid`). Always get written scope approval before pointing any real scanner at an environment you don't own.

License: MIT
