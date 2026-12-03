"""Rule-based log analysis for pasted web/server logs. Pure functions, no network, no storage.
Understands common web access logs (nginx/Apache combined), the key=value demo format, and plain
auth/syslog-style lines. It is rules, not the AI model: the model only understands HDFS event sequences."""
import re
import urllib.parse
from collections import Counter, defaultdict

MAX_LINES = 20000
MAX_BYTES = 2_000_000

ACCESS = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')
KV = re.compile(r'method=(?P<method>[A-Z]+) path=(?P<path>\S+) status=(?P<status>\d{3})')
IP_RE = re.compile(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b')

ATTACKS = [
    ("SQL injection attempt", "high", re.compile(r"(union(\s|\+|%20)+select|or(\s|\+|%20)+1=1|information_schema|sleep\(\d|benchmark\(|'(\s|\+|%20)*(or|and)(\s|\+|%20)|;\s*drop(\s|\+)table)", re.I),
     "Someone is trying to trick your database through a web address or form."),
    ("Script injection (XSS) attempt", "high", re.compile(r"(<script|%3cscript|onerror\s*=|javascript:|<img[^>]+src)", re.I), "Someone is trying to make your pages run their code."),
    ("Path traversal / file grab attempt", "high", re.compile(r"(\.\./|\.\.%2f|%2e%2e|/etc/passwd|/etc/shadow|boot\.ini|win\.ini)", re.I), "Someone is trying to read files outside the web folder."),
    ("Command injection attempt", "high", re.compile(r"(;|%3b|\|\||&&|`|\$\()\s*(cat|wget|curl|id|whoami|nc|bash|sh)\b", re.I), "Someone is trying to run commands on your server."),
    ("Log4Shell-style probe", "high", re.compile(r"\$\{jndi:", re.I), "A known remote-code-execution probe."),
    ("Probe for sensitive pages", "medium", re.compile(r"(/\.env|/\.git|wp-login|wp-admin|xmlrpc\.php|phpmyadmin|/actuator|/cgi-bin|/admin(\b|/)|/config\.php|\.bak\b|/backup)", re.I), "Bots look for forgotten admin pages and config files."),
]
SCANNER_UA = re.compile(r"(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|wpscan|nuclei|acunetix|nessus|burp|hydra|zmeu)", re.I)
LOGIN_PATH = re.compile(r"(login|signin|sign-in|auth|wp-login|admin)", re.I)
SSH_FAIL = re.compile(r"(Failed password|Invalid user|authentication failure).*?(?:from|rhost=)\s*(\d{1,3}(?:\.\d{1,3}){3})", re.I)

SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}


def _trim(s, n=170):
    s = s.replace("\t", " ")
    return s if len(s) <= n else s[:n] + "..."


def analyze(text):
    if len(text.encode("utf-8", "ignore")) > MAX_BYTES:
        raise ValueError(f"Too much text. Limit is {MAX_BYTES // 1_000_000} MB.")
    lines = [l for l in text.splitlines() if l.strip()]
    if len(lines) > MAX_LINES:
        raise ValueError(f"Too many lines. Limit is {MAX_LINES}.")
    if not lines:
        raise ValueError("Paste some log lines first.")
    parsed = 0
    per_ip = Counter()
    s4xx_ip, s404_ip, authfail_ip = Counter(), Counter(), Counter()
    status_c = Counter()
    hits = defaultdict(list)       # attack name -> sample lines
    hit_ips = defaultdict(Counter)
    scanner_ips = Counter()
    ssh_ip = Counter()
    hdfs = sum(1 for l in lines[:200] if "blk_" in l)
    for l in lines:
        m = ACCESS.match(l)
        if m:
            d = m.groupdict()
            parsed += 1
        else:
            k = KV.search(l)
            d = None
            if k:
                d = k.groupdict(); mi = IP_RE.search(l); d["ip"] = mi.group(1) if mi else "-"; d["ua"] = ""
                parsed += 1
        sm = SSH_FAIL.search(l)
        if sm:
            ssh_ip[sm.group(2)] += 1
        if d:
            ip, st = d["ip"], d["status"]
            per_ip[ip] += 1
            status_c[st[0] + "xx"] += 1
            if st in ("401", "403") and ip != "-":
                authfail_ip[ip] += 1
            if st.startswith("4"):
                s4xx_ip[ip] += 1
            if st == "404" and ip != "-":
                s404_ip[ip] += 1
            ua = d.get("ua") or ""
            if SCANNER_UA.search(ua):
                scanner_ips[ip] += 1
                hits["Known hacking-tool user agent"].append(l)
                hit_ips["Known hacking-tool user agent"][ip] += 1
            target = urllib.parse.unquote(urllib.parse.unquote(d["path"]))
        else:
            target = urllib.parse.unquote(l)
            mi = IP_RE.search(l); ip = mi.group(1) if mi else "-"
        for name, sev, rx, why in ATTACKS:
            if rx.search(target):
                hits[name].append(l)
                hit_ips[name][ip] += 1
    findings = []
    sev_of = {a[0]: (a[1], a[3]) for a in ATTACKS}
    sev_of["Known hacking-tool user agent"] = ("high", "Automated attack or scanning tools announce themselves in the User-Agent field.")
    for name, samples in hits.items():
        sev, why = sev_of[name]
        findings.append({"severity": sev, "title": f"{name} ({len(samples)} lines)", "what": why,
                         "fix": "Make sure your site validates input, is patched, and consider blocking the repeat source IPs at your firewall or host.",
                         "ips": [f"{i} ({c})" for i, c in hit_ips[name].most_common(5)], "samples": [_trim(s) for s in samples[:3]]})
    for ip, c in authfail_ip.most_common(5):
        if c >= 10:
            findings.append({"severity": "high", "title": f"Possible password guessing from {ip} ({c} blocked logins)",
                             "what": "Many 401/403 responses from one address in a short log. That is what brute-force login attempts look like.",
                             "fix": "Add login rate limits or lockouts, use multi-factor login, block the address.", "ips": [ip], "samples": []})
    for ip, c in s404_ip.most_common(5):
        if c >= 20:
            findings.append({"severity": "medium", "title": f"{ip} requested {c} pages that do not exist",
                             "what": "Running through lots of missing pages is how scanners hunt for hidden files.", "fix": "Rate-limit or block it.", "ips": [ip], "samples": []})
    for ip, c in ssh_ip.most_common(5):
        if c >= 5:
            findings.append({"severity": "high", "title": f"{c} failed server logins from {ip}", "what": "Repeated failed password or invalid-user lines are brute-force attempts on SSH or similar.",
                             "fix": "Use key-only SSH login, install fail2ban, close the port to the world if possible.", "ips": [ip], "samples": []})
    if parsed and status_c.get("5xx", 0) / parsed > 0.05 and status_c.get("5xx", 0) >= 5:
        findings.append({"severity": "medium", "title": f"{status_c['5xx']} server errors ({round(100 * status_c['5xx'] / parsed)}% of requests)", "what": "Your app is failing on a noticeable share of requests. Could be a bug or someone provoking errors.",
                         "fix": "Check the app's error log for the matching times.", "ips": [], "samples": []})
    notes = []
    if hdfs >= 5:
        notes.append("These look like HDFS (Hadoop) logs. The AI model on the other tab works on HDFS data, but it needs each block's events converted to numbers first, which this page does not do yet.")
    if parsed < len(lines) * 0.5:
        notes.append(f"Only {parsed} of {len(lines)} lines were recognised as web request logs, so only generic checks ran on the rest.")
    if not findings:
        notes.append("No attack patterns or abuse found by these rules. That does not prove the logs are clean: rules only catch what they know.")
    findings.sort(key=lambda f: SEV[f["severity"]])
    return {"lines": len(lines), "recognised_web_requests": parsed, "status_groups": dict(status_c), "top_ips": [{"ip": i, "requests": c} for i, c in per_ip.most_common(5)],
            "findings": findings, "notes": notes}
