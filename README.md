# Phishing Website Detection (Machine Learning)

Classifies a website as **phishing** or **legitimate** from its URL structure, domain
properties, and (optionally) HTML/JavaScript content.

## Project layout

```
phishing-detection/
├── app.py                  Flask web UI + JSON API
├── templates/index.html    Web page (PhishGuard UI)
├── static/style.css, app.js  Styling, animated risk gauge, API calls
├── requirements.txt
├── data/sample_dataset.csv Synthetic demo data (url, html, label)
├── src/
│   ├── features.py         Feature extraction (stdlib only)
│   ├── generate_data.py    Synthetic dataset generator (demo only)
│   ├── train.py            Trains/compares 3 models, saves best + reports
│   ├── predict.py          CLI inference
│   └── fetch.py            Static HTML downloader (no JS executed)
├── tests/test_features.py  Unit tests
├── models/                 Saved model (created by train.py)
└── reports/                metrics.json, confusion matrix, ROC, feature importance
```

## Features (≈ 40 URL/domain + 22 content)

| Family | Examples |
|---|---|
| URL structure | length, dots/hyphens/`@`/`%`, digit ratio, entropy, `//` in path, keyword count (`login`, `verify`, ...) |
| Domain info | IP-as-host, subdomain count, suspicious TLD, URL shortener, punycode, non-standard port, brand name in subdomain/path (`paypal.x.xyz`) |
| HTML / JavaScript | password fields, form action external/empty, hidden iframes, external resource & link ratios, right-click blocking, `onmouseover`, `eval/unescape/atob`, meta-refresh, missing `<title>` |

## Quick start

```powershell
cd phishing-detection
python -m venv .venv ; .\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt

python -m unittest discover -s tests      # feature tests (no dependencies needed)
python src/train.py                        # train + evaluate + save model & reports
python src/predict.py "http://paypal.secure-login.account-verify.xyz/signin"
python app.py                              # http://127.0.0.1:5000
```

API: `POST /api/predict` with `{"url": "...", "fetch": false}`.

Two models are trained: **url** (URL/domain features only) and **full** (adds HTML/JS features).
The app uses `full` when the page content was downloaded and `url` otherwise.

## Using real data (important)

Raw PhishTank/OpenPhish feeds contain **only phishing URLs and no `label` column**. Combine them with a
list of legitimate sites using the helper script:

```powershell
# data/real_dataset.csv = PhishTank feed, data/tranco.csv = Tranco top-1m (rank,domain)
python src/prepare_dataset.py --host-only      # fair baseline (domains only)
python src/prepare_dataset.py --out data/prepared_dataset.csv   # keeps paths (see note)
python src/train.py --data data/prepared_dataset.csv
```
Note: Tranco has domains only, so with paths kept the model can cheat ("has a path ⇒ phishing").
Run `--host-only` first as the honest baseline.

`data/sample_dataset.csv` is **synthetic** so the project runs offline. Scores on it
are meaningless for real-world accuracy. For a real model, build a CSV with columns
`url,label` (and optionally `html`; `label` 1 = phishing, 0 = legitimate) from:

- Phishing: [PhishTank](https://phishtank.org/developer_info.php), [OpenPhish](https://openphish.com/)
- Legitimate: [Tranco](https://tranco-list.eu/), Majestic Million

Then: `python src/train.py --data your.csv` (add `--no-html` for URL-only). Keep the
classes realistically imbalanced in evaluation, split by time or domain to avoid leakage,
and prefer precision/recall/PR-AUC over accuracy.

## Notes & limitations

- URL-only models are fast and safe but miss phishing on compromised legitimate domains; content features help.
- Domain age (WHOIS), TLS certificate details, and traffic rank (Tranco) are strong signals but need
  network lookups; add them in `features.py` as extra columns if you have access.
- `--fetch` downloads HTML only (no JavaScript is executed), but only point it at sites you're comfortable contacting.

