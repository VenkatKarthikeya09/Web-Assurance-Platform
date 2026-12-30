#!/usr/bin/env python3
"""Scoped, low-impact web assurance checks with JSON and SARIF output."""
import argparse, json, socket, ssl, sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

CHECKS={
 "strict-transport-security":("HSTS header missing","Enable HSTS after HTTPS coverage and subdomain impact are validated.","low"),
 "content-security-policy":("CSP header missing","Define a restrictive Content-Security-Policy appropriate to the application.","medium"),
 "x-content-type-options":("MIME-sniffing protection missing","Set X-Content-Type-Options: nosniff.","low"),
 "referrer-policy":("Referrer policy missing","Set a Referrer-Policy aligned with privacy requirements.","low"),
 "permissions-policy":("Permissions policy missing","Restrict browser features not needed by the application.","low")
}
def load_scope(path):
    data=json.loads(Path(path).read_text())
    expiry=datetime.fromisoformat(data["expires_utc"].replace("Z","+00:00"))
    if expiry <= datetime.now(timezone.utc): raise PermissionError("Scope authorization has expired.")
    return data

def allowed(parsed, scope):
    if not parsed.hostname: return False
    for target in scope.get("targets",[]):
        if parsed.hostname.lower()==target["hostname"].lower() and parsed.scheme in target["schemes"]:
            return True
    return False

def fetch(url, timeout):
    req=Request(url,headers={"User-Agent":"WebAssurance-Portfolio/2.0"})
    try:
        with urlopen(req,timeout=timeout) as r:
            return r.status,r.geturl(),dict(r.headers.items())
    except HTTPError as e:
        return e.code,e.geturl(),dict(e.headers.items())
    except URLError as e:
        raise RuntimeError(f"Request failed: {e.reason}") from e

def audit(url, scope_path, timeout=5):
    parsed=urlparse(url); scope=load_scope(scope_path)
    if parsed.scheme not in ("http","https") or not allowed(parsed,scope):
        raise PermissionError("URL scheme/hostname is outside the approved scope.")
    status,final_url,headers=fetch(url,timeout)
    findings=[]
    lower={k.lower():v for k,v in headers.items()}
    for key,(title,fix,severity) in CHECKS.items():
        if key not in lower:
            findings.append({"id":"WEB-"+key.upper().replace("-","_"),"title":title,
              "severity":severity,"confidence":"high","evidence":{"header":key,"observed":"absent"},
              "recommendation":fix,"status":"open"})
    if urlparse(final_url).hostname != parsed.hostname:
        findings.append({"id":"WEB-REDIRECT-HOST","title":"Redirect changed hostname","severity":"medium",
          "confidence":"medium","evidence":{"final_url":final_url},
          "recommendation":"Validate that the redirect destination is an approved application-owned hostname.","status":"needs-review"})
    set_cookie=[v for k,v in headers.items() if k.lower()=="set-cookie"]
    for cookie in set_cookie:
        low=cookie.lower()
        for attr in ("secure","httponly","samesite"):
            if attr not in low:
                findings.append({"id":"COOKIE-"+attr.upper(),"title":f"Cookie missing {attr} attribute",
                  "severity":"medium" if attr!="samesite" else "low","confidence":"medium",
                  "evidence":{"set_cookie_excerpt":cookie[:160]},
                  "recommendation":f"Set the {attr} attribute where compatible with application behavior.","status":"open"})
    tls=None
    if parsed.scheme=="https":
        ctx=ssl.create_default_context()
        with socket.create_connection((parsed.hostname,parsed.port or 443),timeout=timeout) as sock:
            with ctx.wrap_socket(sock,server_hostname=parsed.hostname) as ss:
                cert=ss.getpeercert()
        expiry=datetime.strptime(cert["notAfter"],"%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days=(expiry-datetime.now(timezone.utc)).days
        tls={"not_after":expiry.isoformat(),"days_remaining":days}
        if days<30:
            findings.append({"id":"TLS-EXPIRY","title":"TLS certificate expires within 30 days","severity":"medium",
              "confidence":"high","evidence":{"days_remaining":days},
              "recommendation":"Renew the certificate and validate the deployed chain.","status":"open"})
    return {"schema_version":"2.0","assessment_id":datetime.now(timezone.utc).strftime("WA-%Y%m%dT%H%M%SZ"),
      "scope_id":scope["scope_id"],"target":url,"http_status":status,"final_url":final_url,
      "tls":tls,"findings":findings,"generated_utc":datetime.now(timezone.utc).isoformat(),
      "limitations":["Single URL response only","No authenticated testing","No exploit validation","Manual verification required"]}

def to_sarif(report):
    rules=[]; results=[]
    for f in report["findings"]:
        rules.append({"id":f["id"],"name":f["title"],"shortDescription":{"text":f["title"]}})
        level={"high":"error","medium":"warning","low":"note"}.get(f["severity"],"note")
        results.append({"ruleId":f["id"],"level":level,"message":{"text":f["recommendation"]},
                        "properties":{"confidence":f["confidence"],"evidence":f["evidence"]}})
    return {"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",
            "runs":[{"tool":{"driver":{"name":"Web Assurance Portfolio","rules":rules}},"results":results}]}

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url",required=True);ap.add_argument("--scope",required=True);ap.add_argument("--out",default="reports")
    a=ap.parse_args(); report=audit(a.url,a.scope)
    out=Path(a.out);out.mkdir(parents=True,exist_ok=True)
    (out/"assessment.json").write_text(json.dumps(report,indent=2))
    (out/"assessment.sarif").write_text(json.dumps(to_sarif(report),indent=2))
    print(f"{report['assessment_id']}: {len(report['findings'])} finding(s)")
if __name__=="__main__":
    try: main()
    except (ValueError,OSError,PermissionError,RuntimeError,KeyError) as e:
        print(f"assurance: error: {e}",file=sys.stderr);raise SystemExit(2)
