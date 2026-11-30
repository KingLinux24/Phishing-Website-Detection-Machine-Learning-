# Phishing Website Detection using Machine Learning

**Project report**

---

## 1. Abstract
Phishing websites imitate trusted organisations to steal credentials, payment data and personal
information. This project builds a machine-learning system that classifies a website as *phishing* or
*legitimate* from its URL structure and domain properties, and optionally from HTML/JavaScript content.
Three classifiers (Logistic Regression, Random Forest, Gradient Boosting) were trained on 23,206 real domains
(PhishTank phishing feed + Tranco legitimate sites). The best model, Gradient Boosting, reaches
**89.0 % accuracy, 96.1 % phishing precision, 81.4 % recall and 0.93 ROC-AUC** on held-out data. The model is served
through a Flask web application that returns a risk score and a human-readable explanation of the red flags.

## 2. Problem statement
Given a website address, decide whether it is a phishing site, quickly and without requiring the user to
visit it. Blacklists are slow to update (new phishing sites live for hours), so a learned model that
generalises to *unseen* sites is valuable.

## 3. Objectives
1. Collect and label real phishing and legitimate website data.
2. Engineer features from URL structure, domain information and page content.
3. Train and compare several classifiers with cross-validation.
4. Evaluate with metrics appropriate for security (precision, recall, ROC-AUC).
5. Deploy the model in a usable web interface with explanations.

## 4. System architecture

```mermaid
flowchart LR
    A[PhishTank feed] --> C[prepare_dataset.py]
    B[Tranco top sites] --> C
    C --> D[Labelled CSV]
    D --> E[features.py<br/>42 URL/domain features]
    E --> F[train.py<br/>3 models + 5-fold CV]
    F --> G[Best model .joblib]
    G --> H[Flask API + web UI]
    I[User URL] --> H
    H --> J[Risk score + red-flag explanation]
```

## 5. Dataset

| Item | Value |
|---|---|
| Phishing source | PhishTank verified feed (downloaded 30 Nov 2026), 42,261 rows → 42,259 usable |
| Legitimate source | Tranco top-sites list (sample from top 200,000) |
| Final dataset | 23,206 domains, balanced (11,603 phishing / 11,603 legitimate) |
| Split | 80 % train (18,560) / 20 % test (4,641), stratified |
| Unit | Domain level (`scheme://host/`) for both classes |

**Bias controls.** Tranco contains bare domains only, so naive combination lets the model "cheat":
- Paths are removed from both classes (`--host-only`); otherwise "has a path ⇒ phishing".
- The share of `https` among legitimate URLs is matched to the phishing share (89 %).
- A leading `www.` is ignored (it initially made `www.google.com` look like phishing, because only 0.03 % of
  legitimate rows had it versus 3.7 % of phishing rows).
- 30 % of legitimate domains receive a common subdomain (`mail.`, `blog.`, ...). See limitation 3 below.

## 6. Feature engineering (42 URL/domain features)

| Family | Examples |
|---|---|
| Length / counts | URL, host, domain length; dots, hyphens, digits, `@`, `%`; digit ratio |
| Entropy | Shannon entropy of host and path (random-looking names) |
| Domain information | IP address as host, number of subdomains, longest subdomain label, TLD length, suspicious TLD (`.xyz`, `.top`, ...), punycode, non-standard port |
| Obfuscation | URL shorteners, `@` user-info trick, `//` in path, hex encoding |
| Semantics | Sensitive keywords (`login`, `verify`, `secure`, ...), brand name in subdomain or inside a look-alike domain |

An additional **22 HTML/JavaScript features** are implemented (password fields, external form actions,
hidden iframes, right-click blocking, obfuscated JavaScript, external resource ratio, ...). They were validated on
synthetic data only, because no real page-content dataset was available, so the deployed model is URL/domain-only.

## 7. Models and method
- **Logistic Regression** (standardised features, class-balanced), the linear baseline.
- **Random Forest** (300 trees), robust to feature scale and interactions.
- **Gradient Boosting**, sequential trees, usually strongest on tabular data.

Each model was evaluated with stratified 5-fold cross-validation on the training set, then once on the held-out
test set. The best model was chosen by test F1 (ties broken by ROC-AUC).

## 8. Results

| Model | CV F1 | Accuracy | Precision | Recall | F1 | ROC-AUC |
|---|---|---|---|---|---|---|
| Logistic Regression | 0.862 | 0.876 | 0.950 | 0.795 | 0.865 | 0.917 |
| Random Forest | 0.870 | 0.880 | 0.918 | 0.834 | 0.874 | 0.925 |
| **Gradient Boosting** | **0.872** | **0.890** | **0.961** | **0.814** | **0.881** | **0.932** |

Confusion matrix of the best model (test set, derived from the reported precision/recall):

| | Predicted legitimate | Predicted phishing |
|---|---|---|
| **Actually legitimate** | 2,243 | 77 |
| **Actually phishing** | 432 | 1,889 |

Plots: [confusion matrix](../reports/url/confusion_matrix.png) · [ROC curves](../reports/url/roc_curves.png) ·
[feature importance](../reports/url/feature_importance.png).

**Interpretation.** Precision is high (96 %): when the system says "phishing", it is almost always right, so
legitimate sites are rarely blocked (77 false alarms out of 2,320). Recall is lower (81 %): about 1 in 5 phishing
domains is missed, mainly sites on free hosting platforms whose domain name looks harmless. Cross-validation
(0.872) and test (0.881) F1 agree, so the model is not overfitted.

## 9. Web application
Flask serves a single-page UI (`templates/index.html`) and a JSON API (`POST /api/predict`). The page shows an
animated risk gauge, a verdict (safe / suspicious / phishing likely) and a list of the reasons, for example
"brand name appears in a subdomain" or "uses a suspicious TLD".

## 10. Limitations (be upfront about these)
1. **Synthetic-to-real gap avoided, but real-world accuracy is still unknown.** Results come from one
   PhishTank snapshot and one legitimate list; accuracy on tomorrow's phishing, or on other regions, may differ.
2. **Sampling bias in legitimate data.** Tranco contains only *popular* sites, so small legitimate sites (blogs,
   local shops) look more "unusual" and score higher than they should.
3. **Subdomain shortcut.** `longest_subdomain_label` carries about 83 % of the model's feature importance. Part of this is
   genuine (phishing subdomains are long and random), but the legitimate subdomains in the data were generated from a
   short word list, so the model partly learns that vocabulary. A source of *real* legitimate subdomains (e.g. the
   Cisco Umbrella top-1M list, with `--sub-prob 0`) would give a more trustworthy model.
4. **Domain-level only.** URL paths and page content are not used, so phishing pages on compromised legitimate
   domains cannot be caught.
5. **No temporal split.** Phishing campaigns evolve; a production system should train on older data and test on newer.

## 11. Future work
- Add domain age (WHOIS), TLS certificate details and traffic rank, which are the strongest known signals.
- Collect page content for both classes to train the content-aware model on real data.
- Handle class imbalance realistically (real traffic is >99 % legitimate) and optimise the decision threshold.
- Package as a browser extension; retrain periodically on fresh feeds.

## 12. Conclusion
A Gradient Boosting classifier on 42 URL/domain features detects phishing domains with 96 % precision and 81 %
recall on real data, and is deployed in an explainable web interface. The project also demonstrates a practical
data-science lesson: the first real-data run scored 92 % but was inflated by dataset artifacts (`www.` and subdomain
shortcuts); removing them lowered accuracy to 89 %, a more honest estimate.

## 13. References
- PhishTank, https://phishtank.org
- Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation (Le Pochat et al., NDSS 2019), https://tranco-list.eu
- Pedregosa et al., *Scikit-learn: Machine Learning in Python*, JMLR 12, 2011.

