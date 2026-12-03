"""HTTP layer only: validates input, applies limits, calls the modules in eip_core/. Stateless.
Modules: model (AI log model), scanner (website checks), loganalysis (log rules), netguard (SSRF guard), limits."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flask import Flask, jsonify, request

from eip_core import assistant, copilot, limits, loganalysis, scanner
from eip_core.model import AnomalyModel, parse_events
from eip_core.netguard import Blocked

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 2_500_000
MODEL = AnomalyModel()          # loaded once per server instance (module import), reused by every request


def client_key():
    # Trust the rightmost XFF hop (appended by the platform edge), not the client-supplied leftmost.
    xff = request.headers.get("x-forwarded-for", "")
    return (xff.split(",")[-1].strip() or request.remote_addr or "?")


def err(msg, code=400):
    return jsonify({"error": msg}), code


def r_health():
    return jsonify({"ok": True, "model_loaded": True, "version": "0.4", "assistant_backend": "llm" if os.environ.get("GROQ_API_KEY") else "builtin"})


def r_phishmodel():
    import json as _json
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "model", "phish_metrics.json"), encoding="utf-8") as f:
        return jsonify(_json.load(f))


def r_model():
    m = MODEL
    return jsonify({"metrics": m.metrics, "decision_threshold": m.decision, "rare_template_from_id": m.rare_T, "vocabulary": m.K})


def r_samples():
    return jsonify({"samples": [{"index": i, "block_id": s["block_id"], "n_events": s["n_events"]} for i, s in enumerate(MODEL.samples)]})


def r_score():
    body = request.get_json(silent=True) or {}
    if "sample" in body:
        try:
            i = int(body["sample"])
        except (TypeError, ValueError):
            return err("bad sample")
        if not 0 <= i < len(MODEL.samples):
            return err("unknown sample", 404)
        s = MODEL.samples[i]
        res = MODEL.score(s["events"])
        res.update(block_id=s["block_id"], true_label=s["label"], source="held-out test block", events=s["events"])
        return jsonify(res)
    try:
        events = parse_events(body.get("events", ""))
    except ValueError:
        return err("Could not read the event numbers")
    if not 3 <= len(events) <= 20000:
        return err("Need between 3 and 20000 event numbers")
    res = MODEL.score(events)
    res.update(source="pasted sequence", events=events[:400])
    return jsonify(res)


def r_check():
    body = request.get_json(silent=True) or {}
    if body.get("consent") is not True:
        return err("Please tick the box to confirm you own this site or have permission to test it.")
    ok, msg = limits.allow("scan:" + client_key(), per_min=3, per_hour=15, global_per_hour=150)
    if not ok:
        return err(msg, 429)
    try:
        return jsonify(scanner.scan(body.get("url", "")))
    except Blocked as e:
        return err(str(e))


def r_logcheck():
    body = request.get_json(silent=True) or {}
    ok, msg = limits.allow("log:" + client_key(), per_min=10, per_hour=60, global_per_hour=400)
    if not ok:
        return err(msg, 429)
    try:
        return jsonify(loganalysis.analyze(str(body.get("text", ""))))
    except ValueError as e:
        return err(str(e))


def r_assistant():
    body = request.get_json(silent=True) or {}
    q = str(body.get("question", "")).strip()
    if not q:
        return err("Ask a question first")
    ok, msg = limits.allow("ai:" + client_key(), per_min=4, per_hour=30, global_per_hour=250)
    if not ok:
        # keyless answers cost nothing, so a limited visitor still gets one
        res = assistant.builtin_answer(q[:400], assistant.clean_context(body.get("context")))
        return jsonify({"answer": res[0], "backend": "builtin", "model": None, "language": "en", "grounded_in": res[1], "note": "AI answers are rate limited for now. This is the built-in answer."})
    return jsonify(assistant.answer(q, body.get("context"), str(body.get("lang", "en"))))


CB = "https://eip-anomaly-demo.vercel.app/api/github/callback"


def _tok():
    return copilot.unseal(request.cookies.get(copilot.COOKIE))


def r_ghstatus():
    t = _tok() if copilot.key_ready() else None
    login = None
    if t:
        try:
            login = copilot.me(t)
        except Exception:
            login = None
    return jsonify({"configured": copilot.configured(), "token_mode": copilot.key_ready(), "connected": bool(login), "login": login,
                    "install_url": "https://github.com/apps/%s/installations/new" % os.environ.get("GH_APP_SLUG", "")})


def r_ghlogin():
    if not copilot.configured():
        return err("The GitHub connection is not set up on this server yet.", 503)
    url, state = copilot.authorize_url(CB)
    resp = app.make_response(("", 302, {"Location": url}))
    resp.set_cookie(copilot.STATE_COOKIE, copilot.seal(state), max_age=600, httponly=True, secure=True, samesite="Lax", path="/api")
    return resp


def r_ghcallback():
    st = copilot.unseal(request.cookies.get(copilot.STATE_COOKIE))
    if not st or st != request.args.get("state") or not request.args.get("code"):
        return err("Sign-in was cancelled or expired. Go back and try again.")
    try:
        tok = copilot.exchange(request.args["code"], CB)
    except Exception:
        tok = None
    if not tok:
        return err("GitHub did not accept the sign-in. Try again.")
    resp = app.make_response(("", 302, {"Location": "/#/copilot"}))
    resp.set_cookie(copilot.COOKIE, copilot.seal(tok), max_age=copilot.MAXAGE, httponly=True, secure=True, samesite="Lax", path="/api")
    resp.delete_cookie(copilot.STATE_COOKIE, path="/api")
    return resp


def r_ghtoken():
    ok, msg = limits.allow("ght:" + client_key(), per_min=5, per_hour=20, global_per_hour=100)
    if not ok:
        return err(msg, 429)
    tok = str((request.get_json(silent=True) or {}).get("token", "")).strip()
    if not (20 <= len(tok) <= 255) or not tok.replace("_", "").isalnum():
        return err("That does not look like a GitHub token.")
    try:
        login = copilot.me(tok)
    except Exception:
        login = None
    if not login:
        return err("GitHub did not accept that token.", 400)
    resp = jsonify({"ok": True, "login": login})
    resp.set_cookie(copilot.COOKIE, copilot.seal(tok), max_age=copilot.MAXAGE, httponly=True, secure=True, samesite="Lax", path="/api")
    return resp


def r_ghlogout():
    resp = jsonify({"ok": True})
    resp.delete_cookie(copilot.COOKIE, path="/api")
    return resp


def _gh_guard(kind):
    t = _tok()
    if not t:
        return None, err("Connect GitHub first.", 401)
    ok, msg = limits.allow(kind + ":" + client_key(), per_min=6, per_hour=30, global_per_hour=200)
    if not ok:
        return None, err(msg, 429)
    return t, None


def r_ghrepos():
    t, e = _gh_guard("ghr")
    if e:
        return e
    try:
        return jsonify({"repos": copilot.repos(t)})
    except copilot.GHError as ex:
        return err(str(ex), 502)


def _plan_for(t, body):
    findings = None
    url = str(body.get("url", "")).strip()
    if url:
        if body.get("consent") is not True:
            raise copilot.GHError("Tick the box to confirm you own the site to scan it.")
        try:
            findings = scanner.scan(url).get("findings", [])
        except Blocked as ex:
            raise copilot.GHError(str(ex))
    return copilot.plan(t, str(body.get("repo", "")), findings), findings is not None


def r_ghplan():
    t, e = _gh_guard("ghp")
    if e:
        return e
    try:
        p, scanned = _plan_for(t, request.get_json(silent=True) or {})
    except copilot.GHError as ex:
        return err(str(ex), 400)
    return jsonify(dict(p, scanned=scanned))


def r_ghpr():
    t, e = _gh_guard("ghpr")
    if e:
        return e
    body = request.get_json(silent=True) or {}
    if body.get("approve") is not True:
        return err("Approve the plan first.")
    try:
        p, scanned = _plan_for(t, body)   # re-planned server side; the browser cannot choose file contents
        return jsonify(copilot.open_pr(t, str(body.get("repo", "")), p, scanned))
    except copilot.GHError as ex:
        return err(str(ex), 400)


ROUTES = {"assistant": ("POST", r_assistant), "health": ("GET", r_health), "model": ("GET", r_model), "samples": ("GET", r_samples),
          "score": ("POST", r_score), "check": ("POST", r_check), "logcheck": ("POST", r_logcheck), "phishmodel": ("GET", r_phishmodel),
          "ghstatus": ("GET", r_ghstatus), "ghlogin": ("GET", r_ghlogin), "ghcallback": ("GET", r_ghcallback), "ghlogout": ("POST", r_ghlogout), "ghtoken": ("POST", r_ghtoken),
          "ghrepos": ("GET", r_ghrepos), "ghplan": ("POST", r_ghplan), "ghpr": ("POST", r_ghpr)}


@app.route("/api/index", methods=["GET", "POST"])
def dispatch():
    route = ROUTES.get(request.args.get("r", ""))
    if not route or route[0] != request.method:
        return err("not found", 404)
    return route[1]()


@app.errorhandler(413)
def too_big(_):
    return err("That is too large for the demo (limit about 2.5 MB)", 413)
