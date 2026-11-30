"""Build a labelled training CSV (url,label) from real sources.

  phishing   : PhishTank / OpenPhish feed CSV (must have a `url` column)
  legitimate : Tranco top-sites list (CSV lines `rank,domain`, no header)

    python src/prepare_dataset.py --phish data/real_dataset.csv --legit data/tranco.csv

Bias guards (otherwise the model learns shortcuts instead of phishing behaviour):
  * the share of https:// among legit URLs mirrors the phishing share
  * `--host-only` strips paths from BOTH classes (Tranco has domains only, so paths
    would otherwise be a giveaway for the phishing class)
"""
from __future__ import annotations

import argparse
import csv
import random
import sys
from pathlib import Path
from urllib.parse import urlsplit

csv.field_size_limit(min(sys.maxsize, 2**31 - 1))
ROOT = Path(__file__).resolve().parents[1]
COMMON_SUBS = ["mail", "blog", "support", "shop", "app", "docs", "en", "login", "accounts", "secure",
               "my", "m", "api", "help", "store", "news", "portal", "cdn", "id", "web"]


def read_phish(path: Path) -> list[str]:
    urls, seen, total = [], set(), 0
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        rd = csv.DictReader(fh)
        if not rd.fieldnames or "url" not in rd.fieldnames:
            sys.exit(f"{path} has no 'url' column (found: {rd.fieldnames})")
        for row in rd:
            total += 1
            if "verified" in row and (row["verified"] or "").lower() != "yes":
                continue
            u = (row["url"] or "").strip()
            if "://" not in u or u in seen:
                continue
            seen.add(u)
            urls.append(u)
    print(f"Phishing: {len(urls)} usable of {total} rows ({path.name})")
    return urls


def read_legit(path: Path, top: int) -> list[str]:
    domains = []
    with path.open(newline="", encoding="utf-8", errors="replace") as fh:
        for row in csv.reader(fh):
            if not row:
                continue
            d = row[-1].strip().lower()  # works for `rank,domain` and `domain`
            if d and "." in d and not d.replace(".", "").isdigit():
                domains.append(d)
            if len(domains) >= top:
                break
    print(f"Legitimate: {len(domains)} domains read ({path.name})")
    return domains


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--phish", default=str(ROOT / "data" / "real_dataset.csv"))
    ap.add_argument("--legit", default=str(ROOT / "data" / "tranco.csv"))
    ap.add_argument("--out", default=str(ROOT / "data" / "prepared_dataset.csv"))
    ap.add_argument("--top", type=int, default=200_000, help="sample legit domains from the top-N ranks")
    ap.add_argument("--max-phish", type=int, default=30_000)
    ap.add_argument("--ratio", type=float, default=1.0, help="legit rows per phishing row")
    ap.add_argument("--host-only", action="store_true", help="drop paths/queries for both classes")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--sub-prob", type=float, default=0.3,
                    help="share of legit domains given a common subdomain (mail., blog., ...)")
    a = ap.parse_args()
    r = random.Random(a.seed)

    for p in (a.phish, a.legit):
        if not Path(p).exists():
            sys.exit(f"Missing file: {p}")

    phish = read_phish(Path(a.phish))
    r.shuffle(phish)
    phish = phish[: a.max_phish]
    if a.host_only:
        phish = list({f"{s.scheme}://{s.netloc}/" for s in map(urlsplit, phish)})

    https_share = sum(u.startswith("https://") for u in phish) / max(len(phish), 1)
    legit_domains = read_legit(Path(a.legit), a.top)
    n_legit = min(int(len(phish) * a.ratio), len(legit_domains))
    legit_domains = r.sample(legit_domains, n_legit)
    legit = []
    for d in legit_domains:
        # Tranco lists bare domains; real legitimate sites often live on subdomains too.
        # Without this the model learns "has a subdomain => phishing".
        if r.random() < a.sub_prob:
            d = f"{r.choice(COMMON_SUBS)}.{d}"
        legit.append(f"{'https' if r.random() < https_share else 'http'}://{d}/")

    rows = [(u, 1) for u in phish] + [(u, 0) for u in legit]
    r.shuffle(rows)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["url", "label"])
        w.writerows(rows)
    print(f"Wrote {len(rows)} rows (phishing={len(phish)}, legit={len(legit)}, "
          f"https share={https_share:.0%}, host_only={a.host_only}) -> {out}")


if __name__ == "__main__":
    main()

