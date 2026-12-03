"""Built-in knowledge base for the assistant: short, vetted how-to answers. Used two ways:
1) as the whole answer source when no LLM key is configured (keyless mode), and
2) as grounding text handed to the LLM, so it explains from vetted material instead of guessing."""

# keys: words that make the entry relevant. fids: scanner finding ids (prefix match) that pull it in.
KB = [
    {"id": "csp", "keys": ["csp", "content-security-policy", "content security policy", "script injection", "xss"], "fids": ["csp-"],
     "title": "Content-Security-Policy (CSP)",
     "body": "A CSP header tells the browser which sources may run scripts on your pages, so injected code is blocked.\n"
             "Start safe: send it as Content-Security-Policy-Report-Only first, watch what would break, then enforce.\n"
             "A solid starting value: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'\n"
             "nginx: add_header Content-Security-Policy \"default-src 'self'; ...\" always;\n"
             "Vercel (vercel.json): {\"headers\":[{\"source\":\"/(.*)\",\"headers\":[{\"key\":\"Content-Security-Policy\",\"value\":\"default-src 'self'\"}]}]}\n"
             "Avoid 'unsafe-inline' and 'unsafe-eval'. If you need inline scripts, use a nonce or hash."},
    {"id": "hsts", "keys": ["hsts", "strict-transport", "downgrade", "https only"], "fids": ["hsts-", "no-https"],
     "title": "HSTS and HTTPS",
     "body": "HSTS makes browsers always use HTTPS for your site after the first visit.\nHeader: Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
             "Turn it on only when every subdomain works over HTTPS. Add 'preload' and submit to hstspreload.org only when you are sure, because it is hard to undo.\n"
             "No HTTPS yet? Use your host's built-in certificate or Let's Encrypt (free), then redirect http to https."},
    {"id": "headers", "keys": ["header", "headers", "clickjacking", "nosniff", "referrer", "permissions-policy", "x-frame"], "fids": ["clickjacking", "nosniff", "referrer-", "permissions-", "coop-"],
     "title": "Basic security headers",
     "body": "Four one-line headers cover most of the basics:\nX-Content-Type-Options: nosniff\nX-Frame-Options: DENY  (or CSP frame-ancestors 'none')\nReferrer-Policy: strict-origin-when-cross-origin\nPermissions-Policy: camera=(), microphone=(), geolocation=()\n"
             "nginx: add_header X-Content-Type-Options nosniff always;\nApache: Header always set X-Content-Type-Options \"nosniff\"\nExpress: app.use(require('helmet')())  sets most of these in one line.\nNetlify: a _headers file. Vercel: the headers array in vercel.json."},
    {"id": "cookies", "keys": ["cookie", "cookies", "session", "httponly", "samesite", "secure flag"], "fids": ["cookie-"],
     "title": "Cookie flags",
     "body": "Session cookies should carry three flags: Secure (HTTPS only), HttpOnly (page scripts cannot read it), SameSite=Lax or Strict (limits cross-site requests).\n"
             "Example: Set-Cookie: sid=...; Secure; HttpOnly; SameSite=Lax; Path=/\nExpress: res.cookie('sid', v, {secure:true, httpOnly:true, sameSite:'lax'})\nDjango: SESSION_COOKIE_SECURE = True, SESSION_COOKIE_HTTPONLY = True."},
    {"id": "tls", "keys": ["tls", "ssl", "certificate", "cert", "https", "encryption", "cipher", "tls 1.3"], "fids": ["tls-", "cert-"],
     "title": "TLS and certificates",
     "body": "Allow only TLS 1.2 and 1.3. TLS 1.0 and 1.1 were retired in 2020.\nCertificates: use auto-renewing ones (Let's Encrypt, or your host/CDN). Renew well before expiry; set a reminder at 14 days.\n"
             "nginx: ssl_protocols TLSv1.2 TLSv1.3;\nTest your result with the free SSL Labs test (ssllabs.com/ssltest) for a deeper cipher audit than this scanner does."},
    {"id": "email", "keys": ["spf", "dmarc", "dkim", "email", "spoof", "caa", "mail"], "fids": ["spf-", "dmarc-", "caa-"],
     "title": "Email spoofing protection (SPF, DKIM, DMARC)",
     "body": "SPF says which servers may send mail for your domain. DKIM signs outgoing mail. DMARC tells receivers what to do when checks fail.\n"
             "Order: publish SPF (v=spf1 include:<provider> -all), turn on DKIM at your mail provider, then DMARC: v=DMARC1; p=none; rua=mailto:you@domain. Read the reports for a few weeks, then p=quarantine, then p=reject.\n"
             "If a domain sends no mail: v=spf1 -all and p=reject.\nThis scanner cannot check DKIM from outside, because the DNS name depends on a selector only your mail provider knows."},
    {"id": "cors", "keys": ["cors", "cross-origin", "access-control", "origin"], "fids": ["cors-"],
     "title": "CORS",
     "body": "CORS controls which other websites may read your responses from a browser. Public data can use *. Anything private must name exact origins, and must never reflect whatever Origin the request sends.\n"
             "Express: app.use(cors({origin:['https://app.example.com'], credentials:true}))\nNever combine a reflected origin with Access-Control-Allow-Credentials: true."},
    {"id": "exposed", "keys": ["git", ".env", "exposed", "leak", "secret", "phpinfo", "ds_store", "server-status", "backup"], "fids": ["git-", "env-", "dsstore", "phpinfo", "server-status", "dir-listing"],
     "title": "Exposed files",
     "body": "If /.git or /.env is reachable, assume the secrets in it are stolen: rotate every key and password first, then block the path.\nnginx: location ~ /\\.(?!well-known) { deny all; }\nVercel/Netlify: do not deploy the repo root; deploy only the build folder.\nKeep .env out of the web folder and add it to .gitignore."},
    {"id": "libs", "keys": ["jquery", "bootstrap", "angular", "lodash", "moment", "outdated", "library", "libraries", "cve", "version"], "fids": ["lib:", "old-", "server-version", "x-powered-by", "generator"],
     "title": "Outdated libraries and version leaks",
     "body": "The scanner reads library versions from script file names and compares them with a short built-in list of known-bad ranges. It is a hint, not proof: check your real dependencies with npm audit, pip-audit or GitHub Dependabot.\n"
             "Hide version banners: nginx server_tokens off; Apache ServerTokens Prod; Express app.disable('x-powered-by')."},
    {"id": "mixed", "keys": ["mixed", "http://", "sri", "integrity", "third-party", "subresource"], "fids": ["mixed-", "form-http", "no-sri", "password-over-http"],
     "title": "Mixed content and third-party scripts",
     "body": "Load everything over https://. For third-party scripts add an integrity hash: <script src=... integrity=\"sha384-...\" crossorigin=\"anonymous\">. Or host the file yourself."},
    {"id": "score", "keys": ["score", "grade", "rating", "points"], "fids": [],
     "title": "How the score works",
     "body": "Score = 100 minus 18 per high finding, 7 per medium, 2.5 per low, 0.4 per note, floor 0. Letter grade: A 90+, B 80+, C 65+, D 50+, else F. Each category (encryption, browser protections, cookies, exposed files, email/DNS, page content) is scored the same way on its own findings.\n"
             "It is a transparent summary of this one scan, not a measure of how secure the site really is."},
    {"id": "limits", "keys": ["cannot", "can't", "limit", "limits", "not do", "miss", "pentest", "full test", "penetration", "accuracy", "false"], "fids": [],
     "title": "What this scanner cannot do",
     "body": "It makes ordinary requests to the front page and a few fixed public paths, and does public DNS lookups. It does not log in, crawl, fuzz, scan ports, test for SQL injection or XSS, read your code, or look up your real dependency list. A clean result is not proof of safety. Use it as a first pass before real testing (for example OWASP ZAP against your own staging site)."},
    {"id": "logs", "keys": ["log", "logs", "brute", "attack", "sql injection", "sqlmap", "traversal", "ip", "block"], "fids": [],
     "title": "Reading attack signs in logs",
     "body": "Repeated failed logins from one IP means password guessing: rate-limit logins, add a lockout or CAPTCHA, require MFA.\nUnion/or 1=1 in URLs means SQL injection attempts: use parameterised queries, never string-built SQL.\n../ in paths means path traversal probing: validate file paths. User agents like sqlmap or nikto are scanners.\n"
             "Blocking an IP is a short-term step (attackers rotate). The lasting fix is closing the weakness the requests aim at. Many 404s for admin or .env paths just means someone is looking, not that they got in."},
    {"id": "model", "keys": ["model", "anomalous", "anomaly", "ai", "random forest", "hdfs", "f1", "precision", "recall"], "fids": [],
     "title": "The AI log model",
     "body": "It is a calibrated gradient-boosting model trained on labelled HDFS block logs (Loghub). On held-out blocks it scores F1 0.996 (recall 0.999, 11 false alarms in 57,507), and on test blocks whose exact sequence was never seen in training it catches every anomaly with 8 false alarms. A one-line rare-event rule already scores 0.85, and the unsupervised methods did worse. It only reads HDFS event numbers, so it does not analyse raw nginx or Apache logs. 'Anomalous' means 'resembles past failures', not 'an attack happened'."},
]

ROADMAP = [
    ("1. Case study README with screenshots, architecture diagram and honest limits", "high", "built", "README.md and ARCHITECTURE.md are in the zip."),
    ("2. Honest evaluation: real data, baselines, false positives, what failed", "high", "built (partly)", "HDFS results with baselines are on the site. A dedicated evaluation page with the error breakdown is queued."),
    ("3. Tests and CI that run on every push", "high", "built", "pytest suite and a GitHub Actions file are in the zip. Not pushed anywhere; you decide when."),
    ("4. Two-minute demo video, with the script ready", "high", "script built", "DEMO_SCRIPT.md is in the zip. Recording it is yours."),
    ("5. Wire the investigation queue to the model, so findings and anomalies land in one ranked list", "high", "not built", "This is the idea in the original project pitch and the biggest gap between demo and product."),
    ("6. Raw log parser (Drain3) so the model can read real nginx, Apache and app logs, not only HDFS IDs", "high", "not built", "Turns the model from a benchmark into something that works on logs people actually have."),
    ("7. Stored history and trends (Postgres or Upstash free tier)", "medium", "not built", "Lets users compare scans over time; needs accounts."),
    ("8. Proof of ownership before scanning (DNS TXT record or a file on the site)", "medium", "not built", "Replaces the tick box and makes the tool safe to open up."),
    ("9. Real vulnerability data: CVE, EPSS, CISA KEV lookups for detected software", "medium", "partly in the earlier local prototype", "Not wired to the live site."),
    ("10. Background queue and workers for slow scans, shared rate limits in Redis", "medium", "design only", "Described in the architecture note; today limits are per instance."),
    ("11. Short write-up: problem, related work (8+ papers), method, results, limits, SDG mapping", "medium", "not built", "What the review panel marks."),
]


def retrieve(question, finding_ids=(), k=3):
    q = (question or "").lower()
    words = set(w for w in "".join(c if c.isalnum() or c in ".-:/" else " " for c in q).split() if len(w) > 1)
    scored = []
    for e in KB:
        s = 0.0
        for key in e["keys"]:
            if " " in key or "-" in key or "." in key or ":" in key:
                if key in q:
                    s += 3
            elif key in words:
                s += 2
        if s:
            for fid in e["fids"]:
                if any(x.startswith(fid) or x == fid for x in finding_ids):
                    s += 0.8
            scored.append((s, e))
    scored.sort(key=lambda t: -t[0])
    return [e for _, e in scored[:k]]
