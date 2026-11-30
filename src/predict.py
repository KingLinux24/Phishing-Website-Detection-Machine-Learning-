"""Load the trained models and classify URLs.

    python src/predict.py http://paypal.secure-login.example.xyz/verify
    python src/predict.py --fetch https://example.com     # also download HTML (no JS executed)
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from urllib.parse import urlsplit
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from explain import explain  # noqa: E402
from features import extract_features, normalize_url, to_host_only  # noqa: E402

MODELS_DIR = ROOT / "models"


def load_model(models_dir: Path = MODELS_DIR) -> dict:
    """Return {'url': bundle, 'full': bundle | None}."""
    import joblib
    url_path = Path(models_dir) / "phishing_model_url.joblib"
    if not url_path.exists():
        raise FileNotFoundError(f"{url_path} not found. Run `python src/train.py` first.")
    full_path = Path(models_dir) / "phishing_model_full.joblib"
    return {"url": joblib.load(url_path), "full": joblib.load(full_path) if full_path.exists() else None}


def predict_url(models: dict, url: str, html: str | None = None, threshold: float = 0.5) -> dict:
    """Use the full (URL+HTML) model when real HTML is supplied, else the URL-only model."""
    import pandas as pd
    use_full = bool(html) and models.get("full") is not None
    bundle = models["full"] if use_full else models["url"]
    # Models trained on domain-level data were never shown paths/queries: score the domain only.
    scored_url = to_host_only(url) if bundle.get("host_only") else url
    feats = extract_features(scored_url, html if use_full else None)
    X = pd.DataFrame([feats], columns=bundle["features"]).astype(float)
    p = float(bundle["model"].predict_proba(X)[0, 1])
    note = ""
    if html is not None and not html:
        note = "Page content could not be downloaded; scored from the URL only."
    elif bundle.get("host_only") and (urlsplit(normalize_url(url)).path not in ("", "/")
                                      or urlsplit(normalize_url(url)).query):
        note = "Scored on the domain only (the model was trained on domain-level data)."
    return {"url": url, "phishing_probability": round(p, 4),
            "verdict": "PHISHING" if p >= threshold else "LEGITIMATE", "note": note,
            "model": bundle.get("model_name", ""), "mode": "url+content" if use_full else "url-only",
            "signals": explain(feats, use_full)}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("urls", nargs="+")
    ap.add_argument("--fetch", action="store_true", help="download page HTML for content features")
    ap.add_argument("--threshold", type=float, default=0.5)
    a = ap.parse_args()
    models = load_model()
    for url in a.urls:
        html = None
        if a.fetch:
            from fetch import fetch_html
            html = fetch_html(url) or ""
        r = predict_url(models, url, html, a.threshold)
        print(f"[{r['verdict']:10s}] p(phish)={r['phishing_probability']:.3f} ({r['mode']})  {r['url']}  {r['note']}")


if __name__ == "__main__":
    main()
