# Threat model

Assets: application availability, session cookies, user data, assessment credentials, report evidence.
Trust boundaries: analyst workstation, target web application, DNS/TLS infrastructure, report storage.
Threats: scope confusion, accidental third-party requests, malicious response content, report leakage, stale authorization.
Controls: exact scope manifest, expiry validation, single-URL request, timeouts, no response-body persistence, sanitized reports, restricted storage.
Residual risk: redirects and infrastructure ownership can be complex; manual authorization and review remain mandatory.
