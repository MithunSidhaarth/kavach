"""Passive website checker (v2). Only ordinary GET requests to the site's own public pages, plus
public DNS lookups for the domain. No port scanning, no payloads, no login attempts, no crawling.

Layout:
  fetch / tls_probe / doh      network helpers (everything goes through netguard-validated IPs)
  analyze_* functions          PURE functions: take parsed data, return findings. Unit-tested offline.
  scan()                       orchestration: one sequential hop chain, then all probes in parallel.
A basic health check, not a penetration test."""
import concurrent.futures as cf
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse

from .netguard import Blocked, parse_target, resolve_public

UA = "EIP-basic-checker/2.0 (passive, owner-consented check)"
TIMEOUT = 4.0
MAXBODY = 250_000
CACHE_TTL = 300
_cache = {}

CATS = {"tls": "Encryption (HTTPS/TLS)", "headers": "Browser protections", "cookies": "Cookies",
        "exposure": "Exposed files and info", "email": "Email and DNS", "content": "Page content and libraries"}
WEIGHT = {"high": 18, "medium": 7, "low": 2.5, "info": 0.4}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}



def looks_like_challenge(status, headers, body):
    """True when a bot-protection challenge page was served instead of the site."""
    if status not in (403, 429, 503):
        return False
    b = (body[:80000].decode("utf-8", "ignore") if isinstance(body, (bytes, bytearray)) else str(body)[:80000]).lower()
    sigs = ("vercel security checkpoint", "verifying your browser", "challenge-platform",
            "just a moment...", "cf-chl", "checking your browser", "ddos-guard", "_vdd_challenge")
    return any(x in b for x in sigs)

def F(sev, fid, title, what, fix=None, cat="headers", evidence=None):
    return {"id": fid, "severity": sev, "title": title, "what": what, "fix": fix, "category": cat, "evidence": evidence}


# ------------------------------------------------------------------ network helpers
def fetch(scheme, host, ip, path, verify=True, timeout=TIMEOUT, extra=None):
    port = 443 if scheme == "https" else 80
    sock = socket.create_connection((ip, port), timeout=timeout)
    tls = {}
    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            sock = ctx.wrap_socket(sock, server_hostname=host)
            c = sock.cipher() or ("", "", 0)
            tls = {"version": sock.version(), "cipher": c[0], "bits": c[2]}
            if verify:
                tls["cert"] = sock.getpeercert()
        sock.settimeout(timeout)
        hdrs = {"Host": host, "User-Agent": UA, "Accept": "*/*", "Accept-Encoding": "identity", "Connection": "close"}
        hdrs.update(extra or {})
        req = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        sock.sendall(req.encode("ascii", "ignore"))
        resp = http.client.HTTPResponse(sock)
        t = time.time()
        resp.begin()
        body = resp.read(MAXBODY)
        return {"status": resp.status, "headers": resp.getheaders(), "body": body, "tls": tls, "ttfb_ms": int((time.time() - t) * 1000)}
    finally:
        try:
            sock.close()
        except Exception:
            pass


def tls_probe(host, ip, version):
    """True if the server completes a handshake pinned to this exact TLS version. False if it refuses.
    None if we cannot tell (our own client may not support the version). Only a handshake, no HTTP."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        ctx.minimum_version = version
        ctx.maximum_version = version
    except (ValueError, ssl.SSLError):
        return None
    try:
        s = socket.create_connection((ip, 443), timeout=3)
        try:
            w = ctx.wrap_socket(s, server_hostname=host)
            w.close()
            return True
        finally:
            s.close()
    except ssl.SSLError:
        return False
    except Exception:
        return None


DOH = (("cloudflare-dns.com", "/dns-query"), ("dns.google", "/resolve"))


def doh(name, rtype):
    """Public DNS lookup over HTTPS (JSON). Returns list of answer strings, or None if no resolver answered."""
    for h, p in DOH:
        try:
            c = http.client.HTTPSConnection(h, timeout=3)
            c.request("GET", f"{p}?name={urllib.parse.quote(name)}&type={rtype}", headers={"accept": "application/dns-json", "user-agent": UA})
            r = c.getresponse()
            d = json.loads(r.read(100_000))
            c.close()
            out = []
            for a in d.get("Answer", []) or []:
                data = a.get("data", "")
                if rtype == "TXT":
                    data = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data)) or data.strip('"')
                out.append(data)
            return out
        except Exception:
            continue
    return None


def _h(headers, name):
    name = name.lower()
    return [v for k, v in headers if k.lower() == name]


def _ver(s):
    try:
        return tuple(int(x) for x in s.split(".")[:3])
    except ValueError:
        return None


# ------------------------------------------------------------------ pure analysis
def analyze_tls(tls, cert, verified, probes, now=None):
    """tls: {version,cipher,bits}; cert: getpeercert dict or None; probes: {'1.3':bool|None,'1.2':..,'1.1':..,'1.0':..}"""
    f, ok = [], []
    now = now or time.time()
    ver = tls.get("version", "")
    if ver in ("TLSv1", "TLSv1.1", "SSLv3"):
        f.append(F("high", "tls-old-negotiated", f"Old encryption version in use ({ver})", "Outdated versions have known weaknesses.", "Allow only TLS 1.2 and 1.3.", "tls"))
    elif ver:
        ok.append(f"Encrypted connection negotiated {ver}" + (f" with {tls.get('cipher')}" if tls.get("cipher") else ""))
    if probes.get("1.1") or probes.get("1.0"):
        old = " and ".join(v for v in ("1.0", "1.1") if probes.get(v))
        f.append(F("medium", "tls-legacy-accepted", f"Server still accepts old TLS ({old})",
                   "The server completes a handshake using TLS versions that were retired in 2020. Attackers on the network can try to force visitors onto them.",
                   "Disable TLS 1.0 and 1.1 in the server or CDN settings. Keep 1.2 and 1.3.", "tls", f"handshake succeeded with TLS {old}"))
    elif probes.get("1.1") is False and probes.get("1.0") is False:
        ok.append("Old TLS 1.0 and 1.1 are refused")
    if probes.get("1.3") is True:
        ok.append("TLS 1.3 is supported")
    elif probes.get("1.3") is False:
        f.append(F("low", "tls-no-13", "TLS 1.3 is not supported", "TLS 1.3 is faster and removes older weak options.", "Enable TLS 1.3 on the server or CDN.", "tls"))
    if probes.get("1.2") is False and probes.get("1.3") is True:
        ok.append("TLS 1.2 is off, TLS 1.3 only (strict, may exclude very old devices)")
    if tls.get("bits") and 0 < tls["bits"] < 128:
        f.append(F("medium", "tls-weak-cipher", "Weak cipher in use", f"The negotiated cipher uses only {tls['bits']}-bit keys.", "Prefer AES-128/256-GCM or ChaCha20.", "tls"))
    info = {"version": ver, "cipher": tls.get("cipher"), "supports": {k: v for k, v in probes.items() if v is not None}}
    if cert and verified:
        try:
            left = (ssl.cert_time_to_seconds(cert["notAfter"]) - now) / 86400
            info["expires_in_days"] = int(left)
            iss = dict(x[0] for x in cert.get("issuer", ()))
            info["issuer"] = iss.get("organizationName") or iss.get("commonName")
            info["names"] = [v for k, v in cert.get("subjectAltName", ())][:8]
            if left < 0:
                f.append(F("high", "cert-expired", "The certificate has expired", "Browsers block or warn on expired certificates.", "Renew it now.", "tls"))
            elif left < 14:
                f.append(F("medium", "cert-expiring", f"The certificate expires in {int(left)} days", "If it lapses, visitors get a security warning.", "Renew it, and turn on auto-renewal.", "tls"))
            else:
                ok.append(f"Certificate is valid for {int(left)} more days (issuer: {info.get('issuer') or 'unknown'})")
            if any(str(n).startswith("*.") for _, n in cert.get("subjectAltName", ())):
                f.append(F("info", "cert-wildcard", "Wildcard certificate", "One certificate covers every subdomain. If its key leaks, all subdomains are affected.", "Use separate certificates for sensitive subdomains.", "tls"))
        except Exception:
            pass
    return f, ok, info


def analyze_headers(hdr, final_https):
    f, ok = [], []
    hsts = (_h(hdr, "strict-transport-security") or [None])[0]
    if final_https:
        if not hsts:
            f.append(F("medium", "hsts-missing", "No HSTS header", "Browsers are not told to always use HTTPS for this site, which leaves a window for downgrade attacks.",
                       "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains", "headers"))
        else:
            m = re.search(r"max-age=(\d+)", hsts, re.I)
            age = int(m.group(1)) if m else 0
            if age < 15_552_000:
                f.append(F("low", "hsts-short", "HSTS lifetime is short", f"max-age is {age} seconds. Browsers forget the rule quickly.", "Use max-age=31536000 (one year) or more.", "headers", hsts[:120]))
            else:
                ok.append("HSTS is set with a long lifetime")
            if "includesubdomains" not in hsts.lower():
                f.append(F("info", "hsts-subdomains", "HSTS does not cover subdomains", "Subdomains can still be reached over plain http.", "Add includeSubDomains once all subdomains support HTTPS.", "headers"))
    csp = (_h(hdr, "content-security-policy") or [None])[0]
    if not csp:
        f.append(F("medium", "csp-missing", "No Content-Security-Policy", "This header limits which scripts can run on your pages, which reduces the damage if someone injects code.",
                   "Add a Content-Security-Policy header. Start in report-only mode and tighten it.", "headers"))
    else:
        low = csp.lower()
        weak = []
        for d in re.split(r";\s*", low):
            name = d.split(" ")[0]
            if name in ("script-src", "default-src", "script-src-elem"):
                if "'unsafe-inline'" in d and "nonce-" not in d and "'strict-dynamic'" not in d:
                    weak.append("'unsafe-inline' scripts")
                if "'unsafe-eval'" in d:
                    weak.append("'unsafe-eval'")
                if re.search(r"(^|\s)(\*|https?:|data:)(\s|$)", d):
                    weak.append("wildcard or scheme-wide sources")
        if weak:
            f.append(F("low", "csp-weak", "Content-Security-Policy is weakened", "The policy exists but allows risky sources: " + ", ".join(sorted(set(weak))) + ". These let injected scripts run anyway.",
                       "Remove 'unsafe-inline' and 'unsafe-eval' (use nonces or hashes) and list exact hosts.", "headers", csp[:160]))
        else:
            ok.append("Content-Security-Policy is set and has no obvious weak sources")
        if "frame-ancestors" not in low and not _h(hdr, "x-frame-options"):
            pass
    xfo = (_h(hdr, "x-frame-options") or [None])[0]
    if not xfo and not (csp and "frame-ancestors" in csp.lower()):
        f.append(F("low", "clickjacking", "Page can be shown inside other sites' frames", "Another site could embed yours invisibly and trick visitors into clicking (clickjacking).",
                   "Add X-Frame-Options: DENY (or CSP frame-ancestors 'none').", "headers"))
    else:
        ok.append("Clickjacking protection is set")
    if "nosniff" not in " ".join(_h(hdr, "x-content-type-options")).lower():
        f.append(F("low", "nosniff-missing", "No X-Content-Type-Options", "Browsers may guess file types, which can turn an uploaded file into running code.", "Add: X-Content-Type-Options: nosniff", "headers"))
    else:
        ok.append("X-Content-Type-Options is set")
    rp = (_h(hdr, "referrer-policy") or [None])[0]
    if not rp:
        f.append(F("low", "referrer-missing", "No Referrer-Policy", "Full page addresses may be sent to other sites when visitors click links.", "Add: Referrer-Policy: strict-origin-when-cross-origin", "headers"))
    elif rp.strip().lower() in ("unsafe-url", "no-referrer-when-downgrade"):
        f.append(F("low", "referrer-weak", "Referrer-Policy leaks full addresses", f"The policy is \"{rp[:40]}\".", "Use strict-origin-when-cross-origin.", "headers"))
    else:
        ok.append("Referrer-Policy is set")
    if not _h(hdr, "permissions-policy"):
        f.append(F("info", "permissions-missing", "No Permissions-Policy", "Optional header that switches off browser features (camera, location) your site does not use.", "Add a Permissions-Policy header listing only what you need.", "headers"))
    if not _h(hdr, "cross-origin-opener-policy"):
        f.append(F("info", "coop-missing", "No Cross-Origin-Opener-Policy", "Isolates your page from windows opened by other sites. Useful for apps that handle sensitive data.", "Add: Cross-Origin-Opener-Policy: same-origin (test first, it can break pop-up logins).", "headers"))
    # information leakage
    srv = (_h(hdr, "server") or [""])[0]
    xpb = (_h(hdr, "x-powered-by") or [""])[0]
    xas = (_h(hdr, "x-aspnet-version") or [""])[0]
    if re.search(r"\d+\.\d+", srv):
        f.append(F("low", "server-version", "Server reveals its exact version", f"The Server header says \"{srv[:80]}\". Attackers use exact versions to look up known bugs.", "Hide the version number in your server settings.", "exposure", srv[:80]))
    if xpb:
        f.append(F("low", "x-powered-by", "Technology is advertised", f"X-Powered-By says \"{xpb[:80]}\". It tells attackers what you run.", "Remove the X-Powered-By header.", "exposure", xpb[:80]))
    if xas:
        f.append(F("low", "aspnet-version", "ASP.NET version is advertised", f"X-AspNet-Version says \"{xas[:40]}\".", "Set enableVersionHeader=\"false\".", "exposure"))
    f += analyze_software(srv, xpb)
    return f, ok


def analyze_software(server, powered):
    f = []
    m = re.search(r"apache/(\d+\.\d+\.\d+)", server, re.I)
    if m and _ver(m.group(1)) and _ver(m.group(1)) < (2, 4, 0):
        f.append(F("medium", "old-apache", f"Apache {m.group(1)} is out of support", "Apache 2.2 and older no longer get security fixes.", "Upgrade to a current Apache 2.4 release.", "content", server[:60]))
    m = re.search(r"nginx/(\d+\.\d+\.\d+)", server, re.I)
    if m and _ver(m.group(1)) and _ver(m.group(1)) < (1, 18, 0):
        f.append(F("medium", "old-nginx", f"nginx {m.group(1)} is very old", "This version is several years behind and misses many security fixes.", "Upgrade nginx to a current stable release.", "content", server[:60]))
    m = re.search(r"php/(\d+\.\d+)", powered, re.I)
    if m and _ver(m.group(1)) and _ver(m.group(1)) < (8, 1):
        f.append(F("medium", "old-php", f"PHP {m.group(1)} no longer gets security fixes", "PHP 8.0 and older are past their end of life.", "Upgrade PHP to a supported version (8.2 or newer).", "content", powered[:60]))
    return f


def analyze_cookies(set_cookies, final_https):
    f = []
    for c in set_cookies[:12]:
        name = c.split("=", 1)[0].strip()[:40]
        low = c.lower()
        sess = bool(re.search(r"sess|sid|token|auth|jwt|login|csrf", name.lower()))
        sev = "medium" if sess else "low"
        if final_https and "secure" not in low:
            f.append(F(sev, f"cookie-secure:{name}", f"Cookie \"{name}\" is missing the Secure flag", "It can be sent over an unencrypted connection.", "Add the Secure flag.", "cookies"))
        if "httponly" not in low:
            f.append(F(sev, f"cookie-httponly:{name}", f"Cookie \"{name}\" is readable by page scripts", "If an attacker injects a script, it can steal this cookie.", "Add the HttpOnly flag.", "cookies"))
        m = re.search(r"samesite=(\w+)", low)
        if not m:
            f.append(F("low", f"cookie-samesite:{name}", f"Cookie \"{name}\" has no SameSite setting", "Makes cross-site request forgery easier.", "Add SameSite=Lax (or Strict).", "cookies"))
        elif m.group(1) == "none" and "secure" not in low:
            f.append(F("medium", f"cookie-none:{name}", f"Cookie \"{name}\" is SameSite=None without Secure", "Browsers reject this combination, and it signals a misconfiguration.", "Add Secure or use SameSite=Lax.", "cookies"))
        if sess:
            mx = re.search(r"max-age=(\d+)", low)
            if mx and int(mx.group(1)) > 60 * 60 * 24 * 365:
                f.append(F("info", f"cookie-long:{name}", f"Cookie \"{name}\" lives more than a year", "Long-lived session cookies stay valid if stolen.", "Shorten session lifetimes.", "cookies"))
    return f


def analyze_cors(acao, acac, probe_origin):
    f = []
    if not acao:
        return f, ["No cross-origin access is granted (no CORS headers)"]
    cred = (acac or "").lower() == "true"
    if acao == probe_origin:
        f.append(F("high" if cred else "medium", "cors-reflect", "CORS trusts any website that asks",
                   "The server echoed back a made-up website as allowed" + (" and allows cookies with it, so a hostile page could read a logged-in visitor's data." if cred else ", so other sites can read its responses."),
                   "Allow only an explicit list of your own origins. Never reflect the Origin header.", "headers", f"Origin sent: {probe_origin} -> Access-Control-Allow-Origin: {acao[:60]}"))
    elif acao.strip() == "*":
        f.append(F("info" if not cred else "medium", "cors-wildcard", "CORS allows every origin (*)", "Any site can read this page's responses from a browser. Fine for public data, wrong for anything private.",
                   "Restrict to specific origins if the content is not fully public.", "headers", "Access-Control-Allow-Origin: *"))
    return f, []


def analyze_mixed(body, host, final_https):
    f = []
    if not final_https:
        if re.search(r"<input[^>]+type=[\"']?password", body, re.I):
            f.append(F("high", "password-over-http", "Password box on a page without HTTPS", "Passwords typed here travel unencrypted.", "Serve the page over HTTPS.", "content"))
        return f
    act = re.findall(r"<(?:script|iframe)[^>]+src=[\"'](http://[^\"']+)", body, re.I) + re.findall(r"<link[^>]+rel=[\"']?stylesheet[^>]+href=[\"'](http://[^\"']+)", body, re.I)
    pas = re.findall(r"<(?:img|audio|video|source)[^>]+src=[\"'](http://[^\"']+)", body, re.I)
    if act:
        f.append(F("medium", "mixed-active", "Scripts or styles load over plain http", "A page on https loads code over an unencrypted link, so it can be swapped by an attacker on the network. Browsers usually block this, which also breaks the page.",
                   "Load every script, frame and stylesheet over https://.", "content", ", ".join(a[:70] for a in act[:3])))
    if pas:
        f.append(F("low", "mixed-passive", "Images or media load over plain http", "Browsers show a 'not fully secure' warning, and the images can be swapped.", "Use https:// URLs for all images and media.", "content", ", ".join(a[:70] for a in pas[:3])))
    if re.search(r"<form[^>]+action=[\"']http://", body, re.I):
        f.append(F("medium", "form-http", "A form sends data to a plain http address", "What visitors type into the form is sent unencrypted.", "Point the form action to https://.", "content"))
    if re.search(r"<title>\s*Index of /", body, re.I):
        f.append(F("medium", "dir-listing", "Directory listing is on", "Visitors can browse the folder's files.", "Turn off directory listing in your server settings.", "exposure"))
    return f


LIBS = [  # (name, regex on script URL, check(version tuple)->(severity,msg) or None)
    ("jQuery", r"jquery[-@/.](\d+\.\d+\.\d+)", lambda v: ("medium", "Versions before 3.5.0 have known cross-site scripting bugs (CVE-2020-11022, CVE-2020-11023).") if v < (3, 5, 0) else None),
    ("Bootstrap", r"bootstrap[-@/.](\d+\.\d+\.\d+)", lambda v: ("low", "Bootstrap 3 before 3.4.1 and 4 before 4.3.1 have a known XSS bug (CVE-2019-8331).") if (v < (3, 4, 1) or (4, 0, 0) <= v < (4, 3, 1)) else None),
    ("AngularJS", r"angular(?:js)?[-@/.](1\.\d+\.\d+)", lambda v: ("medium", "AngularJS 1.x reached end of life in January 2022 and no longer gets security fixes.")),
    ("lodash", r"lodash[-@/.](\d+\.\d+\.\d+)", lambda v: ("medium", "Versions before 4.17.21 have known prototype pollution and command injection bugs (e.g. CVE-2021-23337).") if v < (4, 17, 21) else None),
    ("Moment.js", r"moment[-@/.](\d+\.\d+\.\d+)", lambda v: ("low", "Versions before 2.29.4 have a denial-of-service bug (CVE-2022-31129).") if v < (2, 29, 4) else None),
]


def analyze_libraries(body, host):
    f, ok, seen = [], [], []
    srcs = re.findall(r"<script[^>]+src=[\"']([^\"']+)", body, re.I)
    for name, rx, chk in LIBS:
        for s in srcs:
            m = re.search(rx, s, re.I)
            if not m:
                continue
            v = _ver(m.group(1))
            if not v:
                continue
            seen.append(f"{name} {m.group(1)}")
            r = chk(v)
            if r:
                f.append(F(r[0], f"lib:{name.lower()}", f"Possibly outdated library: {name} {m.group(1)}", r[1] + " This is a hint from the file name only; the real version may differ.",
                           f"Upgrade {name} to the latest release.", "content", s[:100]))
            break
    if seen and not any(x["id"].startswith("lib:") for x in f):
        ok.append("Detected libraries look current: " + ", ".join(seen))
    gen = re.search(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", body, re.I)
    if gen and re.search(r"\d+\.\d+", gen.group(1)):
        f.append(F("low", "generator", "Page announces its software version", f"The page says it is built with \"{gen.group(1)[:60]}\". Attackers search for known bugs in that exact version.", "Remove the generator meta tag.", "exposure", gen.group(1)[:60]))
    # subresource integrity for third-party scripts
    ext = []
    for tag in re.findall(r"<script[^>]+src=[\"'](?:https?:)?//[^>]+>", body, re.I):
        sm = re.search(r"src=[\"'](?:https?:)?//([^/\"']+)", tag, re.I)
        if sm and sm.group(1).lower() != host and "integrity=" not in tag.lower():
            ext.append(sm.group(1))
    if ext:
        f.append(F("low", "no-sri", f"{len(ext)} third-party script(s) without integrity check", "If that outside host is hacked, its script runs on your page. A hash (integrity attribute) makes the browser reject a changed file.",
                   "Add integrity=\"sha384-...\" and crossorigin to third-party script tags, or host the file yourself.", "content", ", ".join(sorted(set(ext))[:4])))
    return f, ok, seen


SHARED_SUFFIX = ("vercel.app", "github.io", "netlify.app", "herokuapp.com", "pages.dev", "web.app", "firebaseapp.com", "onrender.com", "azurewebsites.net",
                 "blogspot.com", "wordpress.com", "repl.co", "glitch.me", "fly.dev", "railway.app", "streamlit.app", "hf.space", "workers.dev")
SLD = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "co.in", "ac.in", "gov.in", "org.in", "net.in", "co.jp", "com.br", "co.za", "com.sg", "co.nz"}


def email_domain(host):
    """Return (domain, skip_reason). Rough registrable-domain guess without a full public-suffix list."""
    h = host[4:] if host.startswith("www.") else host
    for s in SHARED_SUFFIX:
        if h == s or h.endswith("." + s):
            return None, f"{host} is on shared hosting ({s}), so email DNS belongs to the host, not this site. Email checks skipped."
    p = h.split(".")
    n = 3 if ".".join(p[-2:]) in SLD else 2
    return ".".join(p[-n:]), None


def analyze_email(domain, spf, dmarc, mx, caa):
    f, ok = [], []
    has_mail = bool(mx) and not (len(mx) == 1 and mx[0].strip().split(" ")[-1] in (".", ""))
    if spf is None and dmarc is None and mx is None:
        return f, ok, {"checked": False}
    spf_rec = next((r for r in (spf or []) if r.lower().startswith("v=spf1")), None)
    dm = next((r for r in (dmarc or []) if r.lower().startswith("v=dmarc1")), None)
    info = {"checked": True, "domain": domain, "mail_enabled": has_mail, "spf": spf_rec, "dmarc": dm, "caa": bool(caa)}
    if not spf_rec:
        f.append(F("medium" if has_mail else "info", "spf-missing", "No SPF record" if has_mail else "No SPF record (no mail setup found)",
                   "SPF lists which servers may send email for the domain. Without it, anyone can more easily fake mail from your address." if has_mail else "No mail servers found. Spoofers can still use your domain name in fake mail unless you say it sends none.",
                   "Add a TXT record: v=spf1 include:<your mail provider> -all" if has_mail else "Add a TXT record: v=spf1 -all", "email"))
    else:
        low = spf_rec.lower()
        if re.search(r"(^|\s)\+all\b", low) or re.search(r"\?all\b", low):
            f.append(F("high", "spf-open", "SPF allows anyone to send as this domain", "The record ends in +all or ?all, which says every server is allowed.", "End the record with -all (strict) or ~all.", "email", spf_rec[:120]))
        elif "-all" in low:
            ok.append("SPF is set and strict (-all)")
        elif "~all" in low:
            ok.append("SPF is set (soft fail ~all)")
        else:
            f.append(F("low", "spf-noend", "SPF record has no ending rule", "Without all it never rejects anything.", "End with -all.", "email", spf_rec[:120]))
        lookups = len(re.findall(r"(?:^|\s)(?:include:|a\b|mx\b|ptr\b|exists:|redirect=)", low))
        if lookups > 10:
            f.append(F("low", "spf-lookups", "SPF may exceed the 10 lookup limit", f"About {lookups} lookups found. Over 10 and receivers treat SPF as broken.", "Flatten or remove unused includes.", "email"))
    if not dm:
        f.append(F("medium" if has_mail else "info", "dmarc-missing", "No DMARC record", "DMARC tells receivers what to do with fake mail and sends you reports about it.",
                   "Add a TXT record at _dmarc: v=DMARC1; p=none; rua=mailto:you@yourdomain, then move to quarantine and reject.", "email"))
    else:
        pm = re.search(r"\bp=(\w+)", dm.lower())
        pol = pm.group(1) if pm else "none"
        info["dmarc_policy"] = pol
        if pol == "none":
            f.append(F("low", "dmarc-none", "DMARC is in monitor-only mode (p=none)", "Fake mail is reported but still delivered.", "After reviewing reports, move to p=quarantine, then p=reject.", "email", dm[:120]))
        else:
            ok.append(f"DMARC policy is {pol}")
    if not caa:
        f.append(F("info", "caa-missing", "No CAA record", "A CAA record limits which companies may issue certificates for your domain.", "Add a CAA record naming your certificate provider.", "email"))
    else:
        ok.append("CAA record limits certificate issuers")
    return f, ok, info


EXPOSED = {  # path -> (id, severity, title, what, fix, content test)
    "/.git/HEAD": ("git-exposed", "high", "Source code repository is exposed (/.git)", "Anyone can download your code history, which often contains passwords and keys.",
                   "Block access to /.git on the server and rotate any secrets that were ever committed.", lambda b: b[:5] == b"ref: "),
    "/.env": ("env-exposed", "high", "An .env file is publicly readable", "These files usually hold passwords and API keys.",
              "Remove it from the web folder immediately and rotate every secret in it.", lambda b: bool(re.search(rb"^[A-Z][A-Z0-9_]{2,}=", b[:2000], re.M)) and b"<html" not in b[:500].lower()),
    "/.DS_Store": ("dsstore-exposed", "medium", "A macOS .DS_Store file is public", "It lists the names of files and folders in that directory, including ones you did not mean to publish.",
                   "Delete .DS_Store files from the web folder and block them.", lambda b: b[:8] == b"\x00\x00\x00\x01Bud1"),
    "/phpinfo.php": ("phpinfo-exposed", "high", "phpinfo() page is public", "It prints server paths, PHP settings and sometimes secrets.", "Delete the file.", lambda b: b"phpinfo()" in b[:60000] or b"PHP Version" in b[:60000]),
    "/server-status": ("server-status", "medium", "Apache server-status page is public", "It shows live requests, visitor IPs and internal URLs.", "Restrict /server-status to localhost.", lambda b: b"Apache Server Status" in b[:5000]),
}
PROBE_PATHS = ["/robots.txt", "/.well-known/security.txt"] + list(EXPOSED)


def analyze_exposure(results):
    f, ok = [], []
    for p, (fid, sev, title, what, fix, test) in EXPOSED.items():
        r = results.get(p, {})
        if r.get("status") == 200 and test(r.get("body", b"")):
            f.append(F(sev, fid, title, what, fix, "exposure", p))
        else:
            ok.append(f"{p} is not exposed")
    r = results.get("/robots.txt", {})
    if r.get("status") == 200 and b"<html" not in r.get("body", b"")[:300].lower():
        dis = [l.split(":", 1)[1].strip() for l in r["body"].decode("utf-8", "ignore").splitlines() if l.lower().startswith("disallow:") and l.split(":", 1)[1].strip() not in ("", "/")]
        hot = [d for d in dis if re.search(r"admin|backup|private|secret|internal|staging|db|config", d, re.I)]
        if hot:
            f.append(F("info", "robots-sensitive", "robots.txt points at sensitive-looking paths", "robots.txt is public. Listing a path there tells attackers where to look: " + ", ".join(hot[:4]),
                       "Protect such paths with login, do not rely on robots.txt to hide them.", "exposure"))
        else:
            ok.append("robots.txt found, nothing sensitive listed")
    s = results.get("/.well-known/security.txt", {})
    if s.get("status") == 200 and b"contact" in s.get("body", b"").lower():
        ok.append("security.txt is published")
    else:
        f.append(F("info", "security-txt", "No security.txt", "A small file telling researchers how to report a problem to you.", "Publish /.well-known/security.txt with a Contact line.", "exposure"))
    return f, ok


def score(findings):
    """Transparent score: 100 minus weights per finding (high 18, medium 7, low 2.5, note 0.4), floor 0.
    Per-category scores use the same weights on that category's findings."""
    def one(fs):
        return max(0, round(100 - sum(WEIGHT[x["severity"]] for x in fs)))
    total = one(findings)
    grade = "A" if total >= 90 else "B" if total >= 80 else "C" if total >= 65 else "D" if total >= 50 else "F"
    cats = {k: {"label": v, "score": one([x for x in findings if x["category"] == k])} for k, v in CATS.items()}
    return {"score": total, "grade": grade, "categories": cats, "method": "100 minus 18 per high, 7 per medium, 2.5 per low, 0.4 per note. A rough summary of this one scan, not a safety rating."}


# ------------------------------------------------------------------ orchestration
def scan(raw_url):
    scheme, host, path = parse_target(raw_url)
    t0 = time.time()
    hit = _cache.get(host)
    if hit and t0 - hit[0] < CACHE_TTL and hit[2] == (scheme, path):
        r = dict(hit[1])
        r["cached"] = True
        return r
    findings, passed, notes = [], [], []
    ip = resolve_public(host)

    cur_scheme, cur_host, cur_path, cur_ip = scheme, host, path, ip
    chain, tls_verified, resp = [], True, None
    for _ in range(5):
        try:
            resp = fetch(cur_scheme, cur_host, cur_ip, cur_path, verify=True)
        except ssl.SSLCertVerificationError as e:
            tls_verified = False
            findings.append(F("high", "cert-untrusted", "The security certificate is not trusted",
                              f"Browsers will show a warning for {cur_host}. Reason: {getattr(e, 'verify_message', 'verification failed')}.",
                              "Install a valid certificate (free ones: Let's Encrypt, or your host's built-in HTTPS).", "tls"))
            try:
                resp = fetch(cur_scheme, cur_host, cur_ip, cur_path, verify=False)
            except Exception:
                resp = None
        except (socket.timeout, TimeoutError):
            raise Blocked("The website took too long to answer")
        except (ConnectionError, OSError, http.client.HTTPException, ssl.SSLError) as e:
            raise Blocked(f"Could not connect to the website ({type(e).__name__})")
        if resp is None:
            break
        chain.append(f"{cur_scheme}://{cur_host}{cur_path} -> {resp['status']}")
        loc = (_h(resp["headers"], "location") or [None])[0]
        if resp["status"] in (301, 302, 303, 307, 308) and loc:
            nu = urllib.parse.urljoin(f"{cur_scheme}://{cur_host}{cur_path}", loc)
            try:
                ns, nh, np_ = parse_target(nu)
                nip = resolve_public(nh)
            except Blocked as e:
                notes.append(f"Redirect to a blocked or invalid address was not followed ({e}).")
                break
            cur_scheme, cur_host, cur_path, cur_ip = ns, nh, np_, nip
            continue
        break
    t_main = time.time() - t0
    challenged = False
    if resp is not None and looks_like_challenge(resp["status"], resp["headers"], resp["body"]):
        challenged = True
        for attempt in range(2):
            time.sleep(1.5)
            try:
                r2 = fetch(cur_scheme, cur_host, resolve_public(cur_host), cur_path, verify=tls_verified)
                chain.append(f"{cur_scheme}://{cur_host}{cur_path} -> {r2['status']} (retry {attempt + 1})")
                if not looks_like_challenge(r2["status"], r2["headers"], r2["body"]):
                    resp = r2
                    challenged = False
                    break
            except Exception:
                pass
    if resp is None:
        return {"target": host, "findings": findings, "passed": passed, "notes": notes, "chain": chain, "counts": {k: 0 for k in SEV_ORDER}}

    final_https = cur_scheme == "https"
    hdr = resp["headers"]
    body = resp["body"].decode("utf-8", "ignore")
    edom, skip = email_domain(cur_host)
    probe_origin = "https://eip-origin-check.example"

    def get(p, extra=None, timeout=3):
        try:
            return fetch(cur_scheme, cur_host, cur_ip, p, verify=tls_verified, timeout=timeout, extra=extra)
        except Exception as e:
            return {"error": type(e).__name__}

    # every independent probe runs at the same time
    t1 = time.time()
    jobs = {}
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        if final_https:
            jobs["http"] = ex.submit(lambda: (lambda: fetch("http", cur_host, cur_ip, "/", timeout=3))() if True else None)
            for k, v in (("1.3", ssl.TLSVersion.TLSv1_3), ("1.2", ssl.TLSVersion.TLSv1_2), ("1.1", ssl.TLSVersion.TLSv1_1), ("1.0", ssl.TLSVersion.TLSv1)):
                jobs["tls" + k] = ex.submit(tls_probe, cur_host, cur_ip, v)
        for p in PROBE_PATHS:
            jobs["p" + p] = ex.submit(get, p)
        jobs["cors"] = ex.submit(get, "/", {"Origin": probe_origin})
        if edom:
            jobs["spf"] = ex.submit(doh, edom, "TXT")
            jobs["dmarc"] = ex.submit(doh, "_dmarc." + edom, "TXT")
            jobs["mx"] = ex.submit(doh, edom, "MX")
            jobs["caa"] = ex.submit(doh, edom, "CAA")
        out = {}
        for k, j in jobs.items():
            try:
                out[k] = j.result(timeout=9)
            except Exception as e:
                out[k] = {"error": type(e).__name__} if not k.startswith(("spf", "dmarc", "mx", "caa", "tls")) else None
    t_par = time.time() - t1

    # --- HTTPS and TLS
    tls_info = {}
    if not final_https:
        findings.append(F("high", "no-https", "The site is not using HTTPS", "Anything visitors send (logins, forms) can be read or changed by someone on the same network.",
                          "Turn on HTTPS and redirect all http:// traffic to https://.", "tls"))
    else:
        probes = {k: out.get("tls" + k) for k in ("1.3", "1.2", "1.1", "1.0")}
        tf, tp, tls_info = analyze_tls(resp["tls"], resp["tls"].get("cert"), tls_verified, probes)
        findings += tf
        passed += tp
        http_r = out.get("http")
        if isinstance(http_r, dict) and "status" in http_r and not challenged:
            loc = (_h(http_r["headers"], "location") or [""])[0]
            if http_r["status"] in (301, 302, 307, 308) and loc.lower().startswith("https://"):
                passed.append("Plain http:// visitors are redirected to https://")
            else:
                findings.append(F("medium", "no-https-redirect", "http:// does not redirect to https://", "Visitors who type the plain address stay on an unencrypted connection.", "Redirect all http:// requests to https://.", "tls"))
        else:
            passed.append("Port 80 (plain http) is closed")
    if len(chain) > 3:
        findings.append(F("info", "long-redirects", f"{len(chain)} redirects before the page loads", "Each redirect adds delay.", "Redirect straight to the final address.", "headers"))

    if challenged:
        libs = []
        findings.append(F("info", "bot-challenge", "Bot protection challenged this check",
                          "The site answered with a bot-protection challenge page instead of the real page, so headers, cookies and page-content checks could not be verified from this network.",
                          None, "headers"))
        notes.append("Partial result: the site served a bot-protection challenge page instead of the real page.")
    else:
        hf, hp = analyze_headers(hdr, final_https)
        findings += hf
        passed += hp
        findings += analyze_cookies(_h(hdr, "set-cookie"), final_https)
        c = out.get("cors") or {}
        if "status" in c:
            cf_, cp = analyze_cors((_h(c["headers"], "access-control-allow-origin") or [None])[0], (_h(c["headers"], "access-control-allow-credentials") or [None])[0], probe_origin)
            findings += cf_
            passed += cp
        findings += analyze_mixed(body, cur_host, final_https)
        lf, lp, libs = analyze_libraries(body, cur_host)
        findings += lf
        passed += lp
        ef, ep = analyze_exposure({p: out.get("p" + p, {}) for p in PROBE_PATHS})
        findings += ef
        passed += ep
    email = {"checked": False}
    if skip:
        notes.append(skip)
    elif edom:
        spf, dmarc, mx, caa = out.get("spf"), out.get("dmarc"), out.get("mx"), out.get("caa")
        if dmarc == [] and edom.count(".") >= 1 and cur_host != edom:
            pass
        mf, mp, email = analyze_email(edom, spf, dmarc, mx, caa)
        findings += mf
        passed += mp
        if not email.get("checked"):
            notes.append("DNS lookups for email security did not answer, so SPF and DMARC were not checked.")
        else:
            notes.append(f"Email checks ran on {edom}. DKIM cannot be checked from outside because its name depends on a selector only the mail sender knows.")

    seen = set()
    uniq = []
    for x in findings:
        if x["id"] in seen:
            continue
        seen.add(x["id"])
        uniq.append(x)
    findings = sorted(uniq, key=lambda x: SEV_ORDER[x["severity"]])
    counts = {k: sum(1 for x in findings if x["severity"] == k) for k in SEV_ORDER}
    try:
        from . import phish
        ml = phish.score_url(f"{cur_scheme}://{cur_host}{cur_path}")
    except Exception:
        ml = None
    result = {"target": cur_host, "checked_url": f"{cur_scheme}://{cur_host}{cur_path}", "ip_checked_is_public": True, "status": resp["status"], "chain": chain,
              "counts": counts, "findings": findings, "passed": passed, "notes": notes, "tls": tls_info, "email": email, "libraries": libs,
              "server_ttfb_ms": resp.get("ttfb_ms"), "checks_run": len(findings) + len(passed), "score": score(findings),
              "timing": {"first_page_s": round(t_main, 2), "parallel_probes_s": round(t_par, 2), "total_s": round(time.time() - t0, 2)},
              "ml": ml,
              "elapsed_s": round(time.time() - t0, 1), "generated_at": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()), "cached": False}
    if len(_cache) > 200:
        _cache.clear()
    _cache[host] = (t0, result, (scheme, path))
    return result
