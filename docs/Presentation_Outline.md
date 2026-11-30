# Presentation Outline: Phishing Website Detection (≈ 10 slides, 8–10 minutes)

**1. Title**: Phishing Website Detection using Machine Learning · your name · date

**2. The problem**
- Phishing steals logins, cards and personal data by imitating trusted sites.
- Blacklists lag behind: new phishing sites live only hours.
- Goal: judge a link *before* the user trusts it.

**3. Approach (one diagram)**
PhishTank + Tranco → labelled data → 42 features → 3 models → best model → web app
(use the flowchart from the report)

**4. Data**
- 11,603 real phishing domains (PhishTank) + 11,603 legitimate (Tranco), balanced.
- 80/20 stratified split; 5-fold cross-validation.
- Mention the bias controls: no paths, matched HTTPS share, `www.` ignored.

**5. Features: what gives phishing away?**
Show 4–5 examples: IP address as host · suspicious TLD (`.xyz`) · brand name in subdomain (`paypal.secure-login.…`) ·
URL shorteners · long random-looking names.

**6. Models compared**: table of the 3 models (Logistic Regression, Random Forest, Gradient Boosting).
Winner: Gradient Boosting, 89 % accuracy, 96 % precision, 81 % recall, 0.93 ROC-AUC.

**7. Results visuals**: confusion matrix + ROC curve (`reports/url/*.png`).
Say: "When it flags phishing it is right 96 % of the time; it misses about 1 in 5."

**8. Live demo**: run `python app.py`
- `wikipedia.org` → safe (14 %)
- `http://paypal.secure-login.account-verify.xyz/signin.php` → phishing (99 %)
- `http://192.168.4.17/chase/verify/index.php` → phishing (89 %)
- Point out the "Why this verdict" list.

**9. Lessons & limitations (shows maturity)**
- First run scored 92 % but was inflated by dataset shortcuts (`www.`, subdomains); fixing them gave an honest 89 %.
- Only popular legitimate sites in the data; no WHOIS or page content yet.

**10. Future work + Q&A**
Domain age/WHOIS · TLS certificate · page-content model · browser extension · periodic retraining.

---
### Likely questions, and short answers
- **Why precision over accuracy?** Blocking real sites erodes trust; missing phishing is costly too, so we report both.
- **Why is recall only 81 %?** Phishing on free hosting platforms has a clean-looking domain; page content and WHOIS would help.
- **Is it overfitted?** CV F1 0.872 vs test F1 0.881, so no.
- **Why Gradient Boosting?** Best ROC-AUC and precision; handles non-linear feature interactions.
- **Real-world accuracy?** Unknown beyond this snapshot; next step is a time-based split on fresh feeds.

