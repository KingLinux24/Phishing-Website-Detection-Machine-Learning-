"""Train and compare phishing-detection models.

Two model variants are trained and saved:
  * url   - URL + domain features only (used when page HTML is unavailable)
  * full  - URL + domain + HTML/JavaScript features (used when HTML was fetched)
`full` is only trained when the CSV has an `html` column.

Usage:
    python src/train.py                         # uses data/sample_dataset.csv (generated if absent)
    python src/train.py --data my.csv           # CSV with columns: url,label[,html]
label: 1 = phishing, 0 = legitimate.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlsplit
import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (ConfusionMatrixDisplay, RocCurveDisplay, accuracy_score,  # noqa: E402
                             classification_report, f1_score, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from features import extract_features, feature_names  # noqa: E402


def build_matrix(df: pd.DataFrame, with_html: bool) -> pd.DataFrame:
    htmls = df["html"] if with_html else [None] * len(df)
    rows = [extract_features(u, h) for u, h in zip(df["url"], htmls)]
    return pd.DataFrame(rows, columns=feature_names(with_html)).astype(float)


def get_models(seed: int) -> dict:
    return {
        "LogisticRegression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=2000, class_weight="balanced")),
        "RandomForest": RandomForestClassifier(n_estimators=300, n_jobs=-1, class_weight="balanced", random_state=seed),
        "GradientBoosting": GradientBoostingClassifier(random_state=seed),
    }


def train_variant(df: pd.DataFrame, with_html: bool, tag: str, a: argparse.Namespace, host_only: bool = False) -> dict:
    print(f"\n=== Variant '{tag}' ({'URL + HTML' if with_html else 'URL only'}) ===")
    X, y = build_matrix(df, with_html), df["label"].to_numpy()
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=a.test_size, stratify=y, random_state=a.seed)

    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=a.seed)
    results, fitted = {}, {}
    for name, model in get_models(a.seed).items():
        cv_f1 = cross_val_score(model, X_tr, y_tr, cv=cv, scoring="f1").mean()
        model.fit(X_tr, y_tr)
        pred, proba = model.predict(X_te), model.predict_proba(X_te)[:, 1]
        results[name] = {
            "cv_f1": round(float(cv_f1), 4),
            "accuracy": round(accuracy_score(y_te, pred), 4),
            "precision": round(precision_score(y_te, pred), 4),
            "recall": round(recall_score(y_te, pred), 4),
            "f1": round(f1_score(y_te, pred), 4),
            "roc_auc": round(roc_auc_score(y_te, proba), 4),
        }
        fitted[name] = model
        print(f"{name:20s} {results[name]}")

    best_name = max(results, key=lambda n: (results[n]["f1"], results[n]["roc_auc"]))
    best = fitted[best_name]
    print(f"\nBest model: {best_name}\n")
    print(classification_report(y_te, best.predict(X_te), target_names=["legitimate", "phishing"]))

    models_dir, rep = ROOT / "models", ROOT / "reports" / tag
    models_dir.mkdir(exist_ok=True)
    rep.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": best, "model_name": best_name, "with_html": with_html, "host_only": host_only,
                 "features": list(X.columns)}, models_dir / f"phishing_model_{tag}.joblib")

    fig, ax = plt.subplots(figsize=(4.5, 4))
    ConfusionMatrixDisplay.from_estimator(best, X_te, y_te, display_labels=["legit", "phish"], ax=ax, colorbar=False)
    ax.set_title(f"Confusion matrix - {best_name} ({tag})")
    fig.tight_layout(); fig.savefig(rep / "confusion_matrix.png", dpi=150); plt.close(fig)

    fig, ax = plt.subplots(figsize=(5, 4))
    for name, m in fitted.items():
        RocCurveDisplay.from_estimator(m, X_te, y_te, name=name, ax=ax)
    ax.plot([0, 1], [0, 1], "k--", lw=0.8); ax.set_title(f"ROC curves ({tag})")
    fig.tight_layout(); fig.savefig(rep / "roc_curves.png", dpi=150); plt.close(fig)

    est = best[-1] if hasattr(best, "steps") else best
    imp = getattr(est, "feature_importances_", None)
    if imp is None and hasattr(est, "coef_"):
        imp = np.abs(est.coef_[0])
    if imp is not None:
        top = pd.Series(imp, index=X.columns).sort_values().tail(20)
        fig, ax = plt.subplots(figsize=(6, 6))
        top.plot.barh(ax=ax); ax.set_title(f"Top features - {best_name} ({tag})")
        fig.tight_layout(); fig.savefig(rep / "feature_importance.png", dpi=150); plt.close(fig)

    return {"best_model": best_name, "n_train": len(X_tr), "n_test": len(X_te), "results": results}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default=str(ROOT / "data" / "sample_dataset.csv"))
    ap.add_argument("--no-html", action="store_true", help="ignore the html column even if present")
    ap.add_argument("--test-size", type=float, default=0.2)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    data_path = Path(a.data)
    if not data_path.exists():
        print(f"{data_path} not found - generating synthetic demo data first.")
        subprocess.check_call([sys.executable, str(ROOT / "src" / "generate_data.py"), "--out", str(data_path)])

    df = pd.read_csv(data_path)
    if "url" not in df.columns or "label" not in df.columns:
        sys.exit(f"{data_path} needs columns 'url' and 'label' (found {list(df.columns)}). "
                 "Raw PhishTank feeds have no label: build one with src/prepare_dataset.py.")
    df = df.dropna(subset=["url", "label"]).drop_duplicates(subset="url")
    df["label"] = df["label"].astype(int)
    has_html = ("html" in df.columns and df["html"].notna().mean() > 0.5) and not a.no_html
    if has_html:
        df["html"] = df["html"].fillna("")
    # Domain-level dataset (every URL is scheme://host/)? Then predictions must also use the domain only.
    paths = df["url"].map(lambda u: urlsplit(u).path in ("", "/") and not urlsplit(u).query)
    host_only = bool(paths.mean() >= 0.99)
    print(f"Loaded {len(df)} rows | phishing={int(df.label.sum())} legit={int((1 - df.label).sum())}"
          f" | domain-level data: {host_only}")

    summary = {"url": train_variant(df, False, "url", a, host_only)}
    if has_html:
        summary["full"] = train_variant(df, True, "full", a, host_only)
    else:  # don't leave a stale content-model from an earlier dataset behind
        stale = ROOT / "models" / "phishing_model_full.joblib"
        if stale.exists():
            stale.unlink()
            print("Removed stale content model (this dataset has no html column).")
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "metrics.json").write_text(json.dumps(summary, indent=2))
    print(f"\nSaved models -> {ROOT / 'models'}\nSaved reports -> {ROOT / 'reports'}")


if __name__ == "__main__":
    main()
