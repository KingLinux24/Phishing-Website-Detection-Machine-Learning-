"""Generate Presentation.pptx (5 slides) for the phishing detection project."""
from pptx import Presentation
from pptx.util import Inches, Pt, Emu
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN

GITHUB = "https://github.com/KingLinux24/Phishing-Website-Detection-Machine-Learning-"
NAVY = RGBColor(0x0B, 0x25, 0x51)
ACCENT = RGBColor(0x1F, 0x6F, 0xB2)
GRAY = RGBColor(0x44, 0x44, 0x44)

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]


def add_slide():
    return prs.slides.add_slide(BLANK)


def title_bar(slide, text, top=Inches(0.35)):
    box = slide.shapes.add_textbox(Inches(0.6), top, Inches(12.1), Inches(0.9))
    tf = box.text_frame
    p = tf.paragraphs[0]
    r = p.add_run(); r.text = text
    r.font.size = Pt(32); r.font.bold = True; r.font.color.rgb = NAVY
    return box


def bullets(slide, items, left=Inches(0.7), top=Inches(1.5), width=Inches(12), height=Inches(5.5), size=20):
    box = slide.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    for i, item in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        if isinstance(item, tuple):
            text, lvl = item
        else:
            text, lvl = item, 0
        p.level = lvl
        r = p.add_run(); r.text = ("• " if lvl == 0 else "– ") + text
        r.font.size = Pt(size - lvl * 2); r.font.color.rgb = GRAY
        p.space_after = Pt(10)
    return box


def header(slide, kicker, title):
    k = slide.shapes.add_textbox(Inches(0.6), Inches(0.25), Inches(12), Inches(0.45))
    r = k.text_frame.paragraphs[0].add_run(); r.text = kicker.upper()
    r.font.size = Pt(14); r.font.bold = True; r.font.color.rgb = ACCENT
    title_bar(slide, title, top=Inches(0.65))


# ---------- Slide 1: Title + Problem ----------
s = add_slide()
bg = s.shapes.add_shape(1, 0, 0, prs.slide_width, prs.slide_height)  # rectangle
bg.fill.solid(); bg.fill.fore_color.rgb = NAVY; bg.line.fill.background()
bg.shadow.inherit = False

t = s.shapes.add_textbox(Inches(0.8), Inches(1.1), Inches(11.7), Inches(1.6))
p = t.text_frame.paragraphs[0]; r = p.add_run()
r.text = "Phishing Website Detection\nusing Machine Learning"
r.font.size = Pt(44); r.font.bold = True; r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

sub = s.shapes.add_textbox(Inches(0.8), Inches(3.0), Inches(11.7), Inches(1.2))
p = sub.text_frame.paragraphs[0]; r = p.add_run()
r.text = "Classifying URLs as phishing or legitimate — before the user trusts them"
r.font.size = Pt(22); r.font.color.rgb = RGBColor(0xBF, 0xDB, 0xFE)

prob = s.shapes.add_textbox(Inches(0.8), Inches(4.6), Inches(11.7), Inches(1.4))
tf = prob.text_frame; tf.word_wrap = True
p = tf.paragraphs[0]; r = p.add_run(); r.text = "The problem"
r.font.size = Pt(18); r.font.bold = True; r.font.color.rgb = RGBColor(0x7D, 0xD3, 0xFC)
p2 = tf.add_paragraph(); r = p2.add_run()
r.text = ("Phishing steals credentials, cards and personal data by imitating trusted sites. "
          "Blacklists lag behind — new phishing sites live for only hours — so we train a "
          "machine-learning model that judges a link before it is visited.")
r.font.size = Pt(18); r.font.color.rgb = RGBColor(0xE0, 0xE7, 0xFF)

gh = s.shapes.add_textbox(Inches(0.8), Inches(6.3), Inches(11.7), Inches(0.8))
p = gh.text_frame.paragraphs[0]; r = p.add_run()
r.text = "GitHub: " + GITHUB
r.font.size = Pt(16); r.font.bold = True; r.font.color.rgb = RGBColor(0x7D, 0xD3, 0xFC)

# ---------- Slide 2: Methodology + Datasets ----------
s = add_slide()
header(s, "02", "Methodology & Datasets")
bullets(s, [
    ("Data pipeline", 0),
    ("PhishTank verified feed (42,261 URLs) + Tranco top-sites (legitimate)", 1),
    ("prepare_dataset.py builds a balanced set: 11,603 phishing / 11,603 legitimate (23,206 domains)", 1),
    ("80/20 stratified split + 5-fold cross-validation; bias controls (no paths, matched HTTPS, www. ignored)", 1),
    ("Feature engineering", 0),
    ("42 URL/domain features: length, entropy, digits, suspicious TLD (.xyz/.top), URL shorteners,", 1),
    ("brand-in-subdomain lookalikes (paypal.secure-login.x.xyz), IP-as-host, punycode, sensitive keywords", 1),
    ("+ 22 HTML/JS features implemented (password fields, hidden iframes, obfuscated JS) — demo data only", 1),
    ("Models & deployment", 0),
    ("Logistic Regression · Random Forest · Gradient Boosting (scikit-learn, joblib)", 1),
    ("Best model → Flask web app (PhishGuard UI): risk gauge, verdict + human-readable 'red flags'", 1),
    ("JSON API: POST /api/predict  {url, fetch}", 1),
], size=18)

# ---------- Slide 3: Results ----------
s = add_slide()
header(s, "03", "Results — Gradient Boosting wins")

rows = [
    ("Model", "Accuracy", "Precision", "Recall", "F1", "ROC-AUC"),
    ("Logistic Regression", "0.876", "0.950", "0.795", "0.865", "0.917"),
    ("Random Forest", "0.880", "0.918", "0.834", "0.874", "0.925"),
    ("Gradient Boosting (best)", "0.890", "0.961", "0.814", "0.881", "0.932"),
]
tbl_shape = s.shapes.add_table(len(rows), len(rows[0]), Inches(0.7), Inches(1.55), Inches(7.6), Inches(2.6))
tbl = tbl_shape.table
tbl.columns[0].width = Inches(2.6)
for c in range(1, 6):
    tbl.columns[c].width = Inches(1.0)
for ri, row in enumerate(rows):
    for ci, val in enumerate(row):
        cell = tbl.cell(ri, ci)
        cell.text = val
        for p in cell.text_frame.paragraphs:
            for r in p.runs:
                r.font.size = Pt(14)
                r.font.bold = (ri == 0 or ri == 3)
                r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF) if ri == 0 else (NAVY if ri == 3 else GRAY)
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY if ri == 0 else (RGBColor(0xDB, 0xEA, 0xF7) if ri == 3 else RGBColor(0xF2, 0xF2, 0xF2))

cap = s.shapes.add_textbox(Inches(0.7), Inches(4.35), Inches(7.6), Inches(1.0))
tf = cap.text_frame; tf.word_wrap = True
p = tf.paragraphs[0]; r = p.add_run()
r.text = ("When it flags a site as phishing it is right 96% of the time; it misses ~1 in 5 "
          "phishing domains (mostly clean-looking hosts on free hosting). CV F1 ≈ test F1 → not overfitted.")
r.font.size = Pt(16); r.font.color.rgb = GRAY

try:
    s.shapes.add_picture("reports/url/confusion_matrix.png", Inches(8.6), Inches(1.5), width=Inches(4.2))
    s.shapes.add_picture("reports/url/roc_curves.png", Inches(8.6), Inches(4.6), width=Inches(4.2))
except Exception as e:
    print("image embed skipped:", e)

# ---------- Slide 4: Demonstration ----------
s = add_slide()
header(s, "04", "Live Demonstration")
bullets(s, [
    ("Run it locally", 0),
    ("python -m venv .venv && pip install -r requirements.txt", 1),
    ("python src/train.py   # trains + saves model + reports", 1),
    ("python app.py         # open http://127.0.0.1:5000", 1),
    ("What you see", 0),
    ("Animated risk gauge + verdict: Safe / Suspicious / Phishing Likely", 1),
    ("'Why this verdict' list — e.g. brand name in subdomain, suspicious TLD (.xyz)", 1),
    ("Example verdicts", 0),
    ("wikipedia.org → Safe (~14% risk)", 1),
    ("paypal.secure-login.account-verify.xyz/signin.php → Phishing (~99%)", 1),
    ("http://192.168.4.17/chase/verify/ → Phishing (~89%)", 1),
    ("CLI: python src/predict.py \"<url>\"   ·   API: POST /api/predict", 0),
], size=18)

# ---------- Slide 5: GitHub ----------
s = add_slide()
header(s, "05", "Project on GitHub")
gh_box = s.shapes.add_textbox(Inches(0.7), Inches(1.6), Inches(12), Inches(1.0))
p = gh_box.text_frame.paragraphs[0]; r = p.add_run()
r.text = GITHUB
r.font.size = Pt(24); r.font.bold = True; r.font.color.rgb = ACCENT

bullets(s, [
    ("Repository contents", 0),
    ("src/ — feature extraction, training pipeline, dataset prep, prediction, explainability", 1),
    ("app.py + templates/ + static/ — Flask web UI (PhishGuard) and JSON API", 1),
    ("models/ — trained Gradient Boosting model (.joblib)", 1),
    ("reports/ — metrics.json, confusion matrix, ROC curves, feature importance", 1),
    ("data/ — prepared real dataset (PhishTank + Tranco), sample data, Tranco list", 1),
    ("docs/ — full project report + detailed presentation outline; tests/ — unit tests", 1),
    ("Docs also cover limitations honestly: subdomain-feature shortcut, sampling bias,", 0),
    ("no WHOIS/TLS signals yet, domain-level only. Future work: domain age, TLS, content model,", 0),
    ("browser extension, periodic retraining.", 0),
], size=18)

prs.save("Presentation.pptx")
print("saved Presentation.pptx")
