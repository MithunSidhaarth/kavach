"""Local dev server: serves the built UI plus the API on one port. Usage: python dev_server.py [dist_dir]"""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "api"))
from flask import send_from_directory
from index import app
DIST = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "public")
for r in ["model", "samples", "score"]:
    pass
REW = {"/api/anomaly/model": "model", "/api/anomaly/samples": "samples", "/api/anomaly/score": "score", "/api/check": "check", "/api/logcheck": "logcheck", "/api/assistant": "assistant", "/api/health": "health"}
_inner = app.wsgi_app
def _mw(environ, start):
    p = environ.get("PATH_INFO", "")
    if p in REW:
        environ["QUERY_STRING"] = "r=" + REW[p]
        environ["PATH_INFO"] = "/api/index"
    return _inner(environ, start)
app.wsgi_app = _mw
@app.route("/")
def home():
    return send_from_directory(DIST, "index.html")
@app.route("/assets/<path:p>")
def assets(p):
    return send_from_directory(os.path.join(DIST, "assets"), p)
if __name__ == "__main__":
    app.run(port=5000)
