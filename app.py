"""HookHunter web application."""
import json
import os
import re
import secrets
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from flask import Flask, Response, abort, flash, jsonify, redirect, render_template, request, session, url_for

from hookhunter import __version__, analyzer, config, parser, store
from hookhunter.report import build_pdf

ROOT = Path(__file__).resolve().parent
app = Flask(__name__, template_folder="hookhunter/templates", static_folder="hookhunter/static")
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    MAX_CONTENT_LENGTH=config.MAX_UPLOAD_MB * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER")),
)

_hits, _lock = defaultdict(deque), threading.Lock()


def allowed(key, limit, window=600):
    """Sliding-window rate limit that protects the shared API quotas."""
    now = time.monotonic()
    with _lock:
        if len(_hits) > 5000:
            _hits.clear()
        hits = _hits[key]
        while hits and now - hits[0] > window:
            hits.popleft()
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True


def visitor():
    """Address used for rate limits."""
    # Render sits behind Cloudflare, which always overwrites CF-Connecting-IP.
    # X-Forwarded-For can be invented by the visitor, so it is only a fallback.
    if os.environ.get("RENDER"):
        address = request.headers.get("CF-Connecting-IP") or request.headers.get("X-Forwarded-For", "").split(",")[0]
        if address.strip():
            return address.strip()[:64]
    return request.remote_addr or ""


def owner():
    if "owner" not in session:
        session["owner"] = secrets.token_hex(16)
        session.permanent = True
    return session["owner"]


def load_samples():
    """The reference analyses shipped in samples/reports."""
    items = [json.loads(p.read_text("utf-8")) for p in sorted((ROOT / "samples" / "reports").glob("*.json"))]
    return {s["id"]: s for s in items}


SAMPLES = load_samples()


def find(ident):
    if not re.fullmatch(r"[0-9a-f]{32}", ident):
        abort(404)
    if ident in SAMPLES:
        return SAMPLES[ident], None
    result, who = store.get(ident)
    if not result:
        abort(404)
    return result, who


@app.context_processor
def shared():
    return {"version": __version__, "github_url": config.GITHUB_URL, "author": config.AUTHOR_NAME, "linkedin_url": config.LINKEDIN_URL, "max_mb": config.MAX_UPLOAD_MB}


@app.after_request
def harden(response):
    response.headers["Content-Security-Policy"] = ("default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
                                                   "font-src 'self'; connect-src 'self'; form-action 'self'; "
                                                   "base-uri 'none'; frame-ancestors 'none'")
    # Browsers ignore this over plain HTTP, so local use is not affected.
    response.headers["Strict-Transport-Security"] = "max-age=31536000"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "same-origin"
    if request.endpoint not in ("static", "health"):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Robots-Tag"] = "noindex" if request.endpoint in ("result", "report", "export") else "all"
    return response


@app.get("/")
def dashboard():
    rows = store.history(owner())
    counts = {v: sum(r["verdict"] == v for r in rows) for v in ("Phishing", "Suspicious", "Low risk")}
    return render_template("dashboard.html", page="dashboard", rows=rows[:5], total=len(rows), counts=counts,
                           samples=list(SAMPLES.values())[:5])


@app.route("/new", methods=["GET", "POST"])
def new():
    if request.method == "GET":
        return render_template("new.html", page="new")
    client = visitor()
    if not allowed("ip:" + client, 15) or not allowed("all", 120):
        flash("Too many analyses in a short time. Wait a few minutes and try again.")
        return render_template("new.html", page="new"), 429
    online = bool(request.form.get("online"))
    try:
        if request.form.get("mode") == "url":
            result = analyzer.analyze_url(request.form.get("url", ""), online)
        else:
            upload = request.files.get("file")
            if not upload or not upload.filename:
                raise ValueError("Choose an .eml file to analyse.")
            if not upload.filename.lower().endswith(".eml"):
                raise ValueError("Only .eml files are supported. In your mail app, use “Save as” or “Download original”.")
            result = analyzer.analyze_email(upload.read(), upload.filename, online)
    except (ValueError, parser.NotAnEmail) as exc:
        flash(str(exc))
        return render_template("new.html", page="new", url=request.form.get("url", "")), 400
    store.save(result, owner())
    return redirect(url_for("result", ident=result["id"]), 303)


@app.get("/analysis/<ident>")
def result(ident):
    data, who = find(ident)
    return render_template("result.html", page="dashboard", r=data, mine=who == owner())


@app.get("/analysis/<ident>/report.pdf")
def report(ident):
    data, _ = find(ident)
    return Response(build_pdf(data), mimetype="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="HookHunter-report-{ident[:8]}.pdf"'})


@app.get("/analysis/<ident>.json")
def export(ident):
    return jsonify(find(ident)[0])


@app.post("/analysis/<ident>/delete")
def delete(ident):
    find(ident)
    if not store.delete(ident, owner()):
        abort(403)
    flash("Analysis deleted.")
    return redirect(url_for("history"), 303)


@app.get("/history")
def history():
    return render_template("history.html", page="history", rows=store.history(owner()), samples=list(SAMPLES.values()))


@app.get("/about")
def about():
    services = [("VirusTotal", bool(config.VT_API_KEY)), ("URLScan.io", True), ("PhishTank", True),
                ("MalwareBazaar", bool(config.ABUSECH_AUTH_KEY))]
    return render_template("about.html", page="about", services=services)


@app.get("/healthz")
def health():
    return {"status": "ok", "version": __version__}


@app.errorhandler(404)
def missing(_):
    return render_template("error.html", page="", title="Not found",
                           text="This analysis does not exist, or it was removed when the server restarted."), 404


@app.errorhandler(413)
def too_large(_):
    return render_template("error.html", page="", title="File too large",
                           text=f"The limit is {config.MAX_UPLOAD_MB} MB per email."), 413


if __name__ == "__main__":
    app.run(debug=False, port=int(os.environ.get("PORT", 5000)))
