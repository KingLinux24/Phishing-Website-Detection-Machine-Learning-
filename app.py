"""Flask web UI + JSON API for the phishing detector.

    python app.py            ->  http://127.0.0.1:5000
    POST /api/predict  {"url": "...", "fetch": true}
"""
import sys
from pathlib import Path

from flask import Flask, jsonify, render_template, request

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from predict import load_model, predict_url  # noqa: E402

app = Flask(__name__)
_bundle = None


def bundle():
    global _bundle
    if _bundle is None:
        _bundle = load_model()
    return _bundle


def run(url: str, fetch: bool) -> dict:
    html = None
    if fetch:
        from fetch import fetch_html
        html = fetch_html(url) or ""  # "" = fetch attempted but failed
    return predict_url(bundle(), url, html)


@app.get("/")
def index():
    return render_template("index.html")


@app.post("/api/predict")
def api_predict():
    body = request.get_json(silent=True) or {}
    url = (body.get("url") or "").strip()
    if not url:
        return jsonify(error="Please enter a URL."), 400
    if len(url) > 2048:
        return jsonify(error="URL is too long (max 2048 characters)."), 400
    try:
        return jsonify(run(url, bool(body.get("fetch"))))
    except FileNotFoundError as e:
        return jsonify(error=str(e)), 503


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
