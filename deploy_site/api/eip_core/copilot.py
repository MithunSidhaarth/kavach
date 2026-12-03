"""Fix-it copilot: signs in with a GitHub App (user-to-server OAuth), reads the repo the user picked,
plans security-header fixes, and opens a pull request. It never writes to the default branch.
Stateless: the GitHub user token lives only in a signed HttpOnly cookie in the user's browser (1 hour).
Env: GH_APP_CLIENT_ID, GH_APP_CLIENT_SECRET, GH_APP_SLUG."""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.github.com"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
COOKIE, STATE_COOKIE, MAXAGE = "eipgh", "eipghs", 3600

# header fixes we are willing to make automatically (safe defaults that rarely break a site)
HEADERS = {
    "Strict-Transport-Security": ("max-age=63072000; includeSubDomains", ["hsts-missing", "hsts-short"]),
    "X-Content-Type-Options": ("nosniff", ["nosniff-missing"]),
    "X-Frame-Options": ("SAMEORIGIN", ["clickjacking"]),
    "Referrer-Policy": ("strict-origin-when-cross-origin", ["referrer-missing", "referrer-weak"]),
    "Permissions-Policy": ("camera=(), microphone=(), geolocation=()", ["permissions-missing"]),
}
# deliberately NOT automated: a wrong value can break the site, so these go in the PR text for a human
MANUAL = {"csp-missing": "Content-Security-Policy: needs a list of the scripts and styles your site really uses. Start with Content-Security-Policy-Report-Only and tighten it.",
          "csp-weak": "Content-Security-Policy allows risky sources. Remove 'unsafe-inline' and 'unsafe-eval' once your scripts allow it.",
          "coop-missing": "Cross-Origin-Opener-Policy: same-origin can break pop-up logins. Test before adding."}


def configured():
    return bool(os.environ.get("GH_APP_CLIENT_ID") and os.environ.get("GH_APP_CLIENT_SECRET"))


def key_ready():
    # Token mode needs a real random signing key from the environment; without one we refuse
    # rather than fall back to a public constant (which would allow cookie/state forgery).
    return bool(os.environ.get("COPILOT_COOKIE_KEY") or os.environ.get("GH_APP_CLIENT_SECRET"))


def _key():
    k = os.environ.get("COPILOT_COOKIE_KEY") or os.environ.get("GH_APP_CLIENT_SECRET")
    if not k:
        raise RuntimeError("cookie signing key not configured")
    return hashlib.sha256(("eip|" + k).encode()).digest()


def seal(v):
    b = base64.urlsafe_b64encode(v.encode()).decode()
    return b + "." + hmac.new(_key(), b.encode(), hashlib.sha256).hexdigest()[:32]


def unseal(c):
    try:
        b, sig = (c or "").rsplit(".", 1)
        if hmac.compare_digest(sig, hmac.new(_key(), b.encode(), hashlib.sha256).hexdigest()[:32]):
            return base64.urlsafe_b64decode(b.encode()).decode()
    except Exception:
        pass
    return None


def authorize_url(redirect_uri):
    state = secrets.token_urlsafe(24)
    q = urllib.parse.urlencode({"client_id": os.environ["GH_APP_CLIENT_ID"], "redirect_uri": redirect_uri, "state": state})
    return "https://github.com/login/oauth/authorize?" + q, state


def exchange(code, redirect_uri):
    data = urllib.parse.urlencode({"client_id": os.environ["GH_APP_CLIENT_ID"], "client_secret": os.environ["GH_APP_CLIENT_SECRET"], "code": code, "redirect_uri": redirect_uri}).encode()
    req = urllib.request.Request("https://github.com/login/oauth/access_token", data=data, headers={"Accept": "application/json", "User-Agent": "sentinel-copilot"})
    with urllib.request.urlopen(req, timeout=12) as r:
        return (json.loads(r.read(20000)) or {}).get("access_token")


class GHError(Exception):
    pass


def gh(token, method, path, body=None):
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28",
                                          "User-Agent": "sentinel-copilot", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=12) as r:
            raw = r.read(2_000_000)
            return json.loads(raw) if raw else {}
    except urllib.error.HTTPError as e:
        if e.code == 404 and method == "GET":
            return None
        raise GHError("GitHub said %d for %s" % (e.code, path.split("?")[0][:60]))


def me(token):
    d = gh(token, "GET", "/user")
    return (d or {}).get("login")


def repos(token):
    """Repositories the token can reach. A GitHub App token lists its installations; a fine-grained token lists
    only the repos its owner selected when making it."""
    out, seen = [], set()
    try:
        inst = gh(token, "GET", "/user/installations?per_page=20") or {}
    except GHError:
        inst = {}
    for i in inst.get("installations", [])[:10]:
        for r in (gh(token, "GET", "/user/installations/%d/repositories?per_page=50" % i["id"]) or {}).get("repositories", []):
            seen.add(r["full_name"]); out.append(r)
    if not out:
        out = gh(token, "GET", "/user/repos?per_page=50&sort=pushed&affiliation=owner,collaborator") or []
    return [{"full_name": r["full_name"], "private": r["private"], "default_branch": r["default_branch"], "can_push": (r.get("permissions") or {}).get("push", False)} for r in out if (r.get("permissions") or {}).get("push", True)]


def _get_file(token, repo, path, ref=None):
    q = "?ref=" + urllib.parse.quote(ref) if ref else ""
    d = gh(token, "GET", "/repos/%s/contents/%s%s" % (repo, urllib.parse.quote(path), q))
    if not d or isinstance(d, list) or d.get("type") != "file":
        return None
    txt = base64.b64decode(d.get("content", "")).decode("utf-8", "replace") if d.get("encoding") == "base64" else ""
    return {"sha": d["sha"], "text": txt}


def wanted_headers(findings):
    """Headers to add. With scan findings: only the ones the scan flagged. Without: the whole safe set."""
    if findings is None:
        return {k: v[0] for k, v in HEADERS.items()}
    ids = {f.get("id") for f in findings}
    return {k: v[0] for k, v in HEADERS.items() if ids & set(v[1])}


def manual_notes(findings):
    ids = {f.get("id") for f in (findings or [])}
    return [MANUAL[i] for i in MANUAL if i in ids]


def _vercel_edit(text, want):
    """Merge headers into vercel.json under source /(.*) without touching other keys. Returns (new_text, added) or None."""
    try:
        cfg = json.loads(text)
    except ValueError:
        return None
    if not isinstance(cfg, dict):
        return None
    hs = cfg.setdefault("headers", [])
    if not isinstance(hs, list):
        return None
    entry = next((h for h in hs if isinstance(h, dict) and h.get("source") == "/(.*)"), None)
    if entry is None:
        entry = {"source": "/(.*)", "headers": []}
        hs.append(entry)
    have = {(x.get("key") or "").lower() for x in entry.get("headers", []) if isinstance(x, dict)}
    added = []
    for k, v in want.items():
        if k.lower() not in have:
            entry.setdefault("headers", []).append({"key": k, "value": v})
            added.append(k)
    return json.dumps(cfg, indent=2) + "\n", added


def _headers_file_edit(text, want):
    have = {l.split(":", 1)[0].strip().lower() for l in text.splitlines() if ":" in l}
    added = [k for k in want if k.lower() not in have]
    if not added:
        return text, []
    body = text
    if "/*" not in body:
        body = (body.rstrip("\n") + "\n" if body.strip() else "") + "/*\n"
    body = body.rstrip("\n") + "\n" + "".join("  %s: %s\n" % (k, want[k]) for k in added)
    return body, added


def snippets(want):
    n = "\n".join("add_header %s \"%s\" always;" % (k, v) for k, v in want.items())
    a = "\n".join("Header always set %s \"%s\"" % (k, v) for k, v in want.items())
    return ("# Security headers to add\n\nYour repo has no Vercel or Netlify header file we could edit safely, so here are the snippets.\n\n"
            "## nginx\n```\n%s\n```\n\n## Apache\n```\n%s\n```\n\n## Cloudflare\nTransform Rules > Modify Response Header, one rule per header above.\n" % (n, a))


def plan(token, repo, findings=None):
    if not REPO_RE.match(repo or ""):
        raise GHError("That repository name does not look right.")
    info = gh(token, "GET", "/repos/" + repo)
    if not info:
        raise GHError("Repository not found, or the app is not installed on it.")
    if not (info.get("permissions") or {}).get("push"):
        raise GHError("The app cannot write to this repository.")
    base = info["default_branch"]
    want = wanted_headers(findings)
    notes = manual_notes(findings)
    changes, skipped = [], []
    if not want:
        return {"repo": repo, "base": base, "changes": [], "manual": notes, "note": "Nothing to fix automatically. The scan found no header gaps we change on our own."}
    vj = _get_file(token, repo, "vercel.json", base)
    nl = _get_file(token, repo, "netlify.toml", base)
    hf = None
    for p in ("public/_headers", "_headers"):
        hf = _get_file(token, repo, p, base)
        if hf:
            hpath = p
            break
    if vj:
        r = _vercel_edit(vj["text"], want)
        if r and r[1]:
            changes.append({"path": "vercel.json", "kind": "update", "sha": vj["sha"], "content": r[0], "headers_added": r[1]})
        elif r:
            skipped = list(want)
    elif hf or nl:
        path = hpath if hf else ("public/_headers" if (gh(token, "GET", "/repos/%s/contents/public?ref=%s" % (repo, urllib.parse.quote(base)))) else "_headers")
        txt, added = _headers_file_edit(hf["text"] if hf else "", want)
        if added:
            changes.append({"path": path, "kind": "update" if hf else "create", "sha": hf["sha"] if hf else None, "content": txt, "headers_added": added})
    else:
        changes.append({"path": "SECURITY_HEADERS.md", "kind": "create", "sha": None, "content": snippets(want), "headers_added": list(want)})
    return {"repo": repo, "base": base, "changes": changes, "manual": notes, "already_present": skipped,
            "note": "" if changes else "Those headers are already set in your config."}


def pr_body(p, scanned):
    lines = ["Opened by Kavach's fix-it copilot after you asked for it. It changes only the files listed below, on this branch, and never touches `%s`." % p["base"], "",
             "**What changed**"]
    for c in p["changes"]:
        lines.append("- `%s`: %s" % (c["path"], ", ".join(c["headers_added"])))
    if p["manual"]:
        lines += ["", "**Needs a human decision (not changed)**"] + ["- " + m for m in p["manual"]]
    lines += ["", "Basis: " + ("a basic passive scan of your site plus this repo's config." if scanned else "a default set of safe headers; no scan was run."),
              "Review the diff before merging. After deploy, re-run the Kavach check to watch the attack paths close. This is not a penetration test."]
    return "\n".join(lines)


def open_pr(token, repo, p, scanned):
    if not p["changes"]:
        raise GHError("Nothing to change.")
    base = p["base"]
    ref = gh(token, "GET", "/repos/%s/git/ref/heads/%s" % (repo, urllib.parse.quote(base)))
    if not ref:
        raise GHError("Could not read the default branch.")
    branch = "sentinel/security-headers-%d" % int(time.time())
    if branch == base:
        raise GHError("Refusing to write to the default branch.")
    gh(token, "POST", "/repos/%s/git/refs" % repo, {"ref": "refs/heads/" + branch, "sha": ref["object"]["sha"]})
    for c in p["changes"]:
        body = {"message": "Add security headers (Kavach copilot): " + ", ".join(c["headers_added"]), "branch": branch,
                "content": base64.b64encode(c["content"].encode()).decode()}
        if c.get("sha"):
            body["sha"] = c["sha"]
        gh(token, "PUT", "/repos/%s/contents/%s" % (repo, urllib.parse.quote(c["path"])), body)
    pr = gh(token, "POST", "/repos/%s/pulls" % repo, {"title": "Add security headers (Kavach copilot)", "head": branch, "base": base, "body": pr_body(p, scanned)})
    return {"pr_url": pr["html_url"], "branch": branch, "number": pr["number"]}
