# Web assurance methodology

## Standards alignment
Use OWASP ASVS as a verification catalogue and OWASP Top 10 as awareness material. The local implementation is a narrow configuration baseline, not full ASVS conformance.

## Assessment phases
1. Authorization: asset owner, exact hostnames, scheme, test window, request budget and emergency contact.
2. Discovery: confirm the application endpoint and architecture with the owner.
3. Baseline: run passive configuration checks.
4. Validation: manually verify evidence and application context.
5. Risk: consider impact, exploitability, exposure, compensating controls and confidence.
6. Remediation: assign owner and due date.
7. Retest: record fixed, partially fixed, accepted risk or false positive.

## Why SARIF
SARIF is a standardized static-analysis results interchange format. Exporting findings as SARIF helps connect security findings to developer tooling and code-scanning workflows.

## Explicit exclusions
No credential attacks, destructive tests, exploit payloads, unrestricted crawling, third-party testing or active scanning without separate authorization.
