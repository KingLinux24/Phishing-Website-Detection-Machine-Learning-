"""Feature extraction for phishing website detection.

Standard-library only, so it can be imported/tested without the ML stack.

Three feature families are provided:
  * URL features      - lexical / structural properties of the URL string
  * Domain features   - offline properties of the host (IP host, subdomains,
                        TLD reputation, punycode, brand impersonation, ...)
  * Content features  - HTML/JavaScript characteristics (forms, password
                        fields, iframes, external resources, right-click
                        blocking, ...). Only computed when HTML is supplied.
"""
from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from html.parser import HTMLParser
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "link",
    "country", "kim", "loan", "men", "party", "review", "science", "stream",
    "download", "racing", "win", "bid", "icu", "buzz", "rest", "zip", "mov",
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "tiny.cc", "rb.gy",
}
KEYWORDS = (
    "login", "signin", "sign-in", "verify", "verification", "account",
    "update", "secure", "security", "banking", "confirm", "password",
    "wallet", "suspend", "unlock", "billing", "invoice", "recover", "alert",
    "support", "webscr", "authenticate",
)
BRANDS = (
    "paypal", "apple", "google", "microsoft", "amazon", "netflix", "facebook",
    "instagram", "whatsapp", "linkedin", "dropbox", "adobe", "chase",
    "wellsfargo", "bankofamerica", "citibank", "hsbc", "icloud", "outlook",
    "office365", "steam", "binance", "coinbase", "dhl", "fedex", "usps",
)
# Minimal public-suffix handling (no network / no extra dependency).
MULTI_PART_SUFFIXES = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
    "co.in", "net.in", "org.in", "co.jp", "com.br", "com.cn", "co.za",
    "co.nz", "com.mx", "com.tr", "com.sg", "com.hk",
}


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------
def normalize_url(url: str) -> str:
    url = (url or "").strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", url):
        url = "https://" + url  # browsers default to HTTPS when no scheme is typed
    return url


def canonical_url(url: str) -> str:
    """Drop a leading 'www.' - it carries no signal and would otherwise act as a dataset shortcut."""
    return re.sub(r"^([a-zA-Z][a-zA-Z0-9+.\-]*://(?:[^/@]*@)?)www\d*\.", r"\1", url, count=1, flags=re.I)


def to_host_only(url: str) -> str:
    """scheme://host/ - for models trained on domain-level data."""
    p = safe_urlparse(normalize_url(url))
    return f"{p.scheme}://{p.netloc}/"


def safe_urlparse(url: str):
    """urlparse that never raises (malformed URLs are common in phishing feeds)."""
    try:
        return urlparse(url)
    except ValueError:
        scheme, _, rest = url.partition("://")
        # Drop the characters that make urlsplit reject the URL (unbalanced brackets).
        return urlparse(f"{scheme}://{rest.replace('[', '').replace(']', '')}")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum(c / n * math.log2(c / n) for c in Counter(text).values())


def is_ip_host(host: str) -> bool:
    host = host.strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    # hex / decimal encoded IPs such as 0x7f000001 or 3232235777
    return bool(re.fullmatch(r"0x[0-9a-fA-F]+|\d{8,10}", host))


def split_host(host: str) -> tuple[str, str, str]:
    """Return (subdomain, registered_domain_label, suffix)."""
    host = host.lower().strip(".")
    parts = host.split(".")
    if len(parts) < 2:
        return "", host, ""
    suffix_len = 2 if ".".join(parts[-2:]) in MULTI_PART_SUFFIXES else 1
    if len(parts) <= suffix_len:
        return "", host, ""
    suffix = ".".join(parts[-suffix_len:])
    domain = parts[-suffix_len - 1]
    subdomain = ".".join(parts[: -suffix_len - 1])
    return subdomain, domain, suffix


# --------------------------------------------------------------------------
# URL + domain features
# --------------------------------------------------------------------------
def url_features(url: str) -> dict[str, float]:
    raw = (url or "").strip()
    full = canonical_url(normalize_url(raw))
    parsed = safe_urlparse(full)
    host = (parsed.hostname or "").lower()
    path, query = parsed.path or "", parsed.query or ""
    subdomain, domain, suffix = split_host(host) if not is_ip_host(host) else ("", host, "")
    tld = suffix.split(".")[-1] if suffix else ""

    tokens = [t for t in re.split(r"[^a-zA-Z0-9]+", host + path + query) if t]
    lower_all = full.lower()
    digits = sum(ch.isdigit() for ch in full)
    letters = sum(ch.isalpha() for ch in full)
    sub_labels = [s for s in subdomain.split(".") if s]

    f: dict[str, float] = {
        # --- lengths ---
        "url_length": len(full),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        # --- character counts ---
        "num_dots": full.count("."),
        "num_hyphens": full.count("-"),
        "num_underscores": full.count("_"),
        "num_at": full.count("@"),
        "num_question": full.count("?"),
        "num_ampersand": full.count("&"),
        "num_equals": full.count("="),
        "num_slashes": path.count("/"),
        "num_percent": full.count("%"),
        "num_digits": digits,
        "digit_ratio": digits / max(len(full), 1),
        "letter_ratio": letters / max(len(full), 1),
        "num_special": sum(not ch.isalnum() for ch in full),
        "url_entropy": shannon_entropy(host + path),
        "host_entropy": shannon_entropy(host),
        # --- domain information ---
        "has_ip_host": int(is_ip_host(host)),
        "num_subdomains": len(sub_labels),
        "host_hyphens": host.count("-"),
        "host_digits": sum(ch.isdigit() for ch in host),
        "domain_length": len(domain),
        "tld_length": len(tld),
        "suspicious_tld": int(tld in SUSPICIOUS_TLDS),
        "is_shortener": int(host in SHORTENERS),
        "has_punycode": int("xn--" in host),
        "non_standard_port": int(parsed.port not in (None, 80, 443)) if _safe_port(parsed) else 0,
        # --- protocol / obfuscation ---
        "is_https": int(parsed.scheme == "https"),
        "double_slash_in_path": int("//" in path),
        "has_userinfo": int(bool(parsed.username)),
        "has_hex_encoding": int(bool(re.search(r"%[0-9a-fA-F]{2}", full))),
        # --- semantics ---
        "num_keywords": sum(lower_all.count(k) for k in KEYWORDS),
        "keyword_in_host": int(any(k in host for k in KEYWORDS)),
        "brand_in_subdomain": int(any(b in subdomain for b in BRANDS)),
        "brand_in_path": int(any(b in path.lower() for b in BRANDS)),
        "brand_in_domain_not_exact": int(any(b in domain and b != domain for b in BRANDS)),
        "num_tokens": len(tokens),
        "avg_token_length": sum(map(len, tokens)) / len(tokens) if tokens else 0,
        "longest_token": max(map(len, tokens), default=0),
        "longest_subdomain_label": max(map(len, sub_labels), default=0),
    }
    return f


def _safe_port(parsed) -> bool:
    try:
        parsed.port  # noqa: B018 - may raise ValueError on malformed ports
        return True
    except ValueError:
        return False


# --------------------------------------------------------------------------
# HTML / JavaScript content features
# --------------------------------------------------------------------------
class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict] = []
        self.inputs: list[dict] = []
        self.anchors: list[str] = []
        self.resources: list[str] = []
        self.iframes: list[dict] = []
        self.scripts = 0
        self.script_text: list[str] = []
        self.title = ""
        self.favicon = ""
        self.meta_refresh = False
        self.event_attrs: Counter = Counter()
        self._in_script = False
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        for k in a:
            if k.startswith("on"):
                self.event_attrs[k] += 1
        if tag == "form":
            self.forms.append(a)
        elif tag == "input":
            self.inputs.append(a)
        elif tag == "a":
            self.anchors.append(a.get("href", ""))
        elif tag in ("img", "script", "link", "source", "embed"):
            src = a.get("src") or a.get("href")
            if src:
                self.resources.append(src)
            if tag == "link" and "icon" in a.get("rel", "").lower():
                self.favicon = a.get("href", "")
            if tag == "script":
                self.scripts += 1
                self._in_script = True
        elif tag == "iframe":
            self.iframes.append(a)
        elif tag == "title":
            self._in_title = True
        elif tag == "meta" and a.get("http-equiv", "").lower() == "refresh":
            self.meta_refresh = True

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False
        elif tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_script:
            self.script_text.append(data)
        elif self._in_title:
            self.title += data


def _is_external(link: str, page_host: str) -> bool:
    link = (link or "").strip()
    if not link or link.startswith(("#", "/", "./", "../", "javascript:", "data:")):
        return False
    if link.startswith(("mailto:", "tel:")):
        return False
    host = (safe_urlparse(link if "//" in link else "//" + link).hostname or "").lower()
    return bool(host) and host != page_host


HTML_FEATURE_NAMES = [
    "html_length", "has_title", "num_forms", "num_password_inputs",
    "num_hidden_inputs", "form_action_external", "form_action_empty",
    "num_iframes", "hidden_iframe", "num_scripts", "script_length",
    "num_anchors", "anchor_empty_ratio", "anchor_external_ratio",
    "resource_external_ratio", "favicon_external", "disables_right_click",
    "has_onmouseover", "has_popup", "has_meta_refresh", "uses_eval_or_unescape",
    "mailto_in_form",
]


def html_features(html: str, page_url: str) -> dict[str, float]:
    page_host = (safe_urlparse(normalize_url(page_url)).hostname or "").lower()
    p = _PageParser()
    try:
        p.feed(html or "")
        p.close()
    except Exception:  # malformed HTML must never crash feature extraction
        pass
    js = "\n".join(p.script_text).lower()
    html_l = (html or "").lower()
    n_anchor = len(p.anchors)
    n_res = len(p.resources)
    actions = [f.get("action", "").strip() for f in p.forms]

    def hidden(fr: dict) -> bool:
        style = fr.get("style", "").replace(" ", "").lower()
        return (fr.get("width") in ("0", "1") or fr.get("height") in ("0", "1")
                or "display:none" in style or "visibility:hidden" in style)

    return {
        "html_length": len(html or ""),
        "has_title": int(bool(p.title.strip())),
        "num_forms": len(p.forms),
        "num_password_inputs": sum(i.get("type", "").lower() == "password" for i in p.inputs),
        "num_hidden_inputs": sum(i.get("type", "").lower() == "hidden" for i in p.inputs),
        "form_action_external": int(any(_is_external(a, page_host) for a in actions)),
        "form_action_empty": int(any(a in ("", "#", "about:blank") for a in actions)),
        "num_iframes": len(p.iframes),
        "hidden_iframe": int(any(hidden(i) for i in p.iframes)),
        "num_scripts": p.scripts,
        "script_length": len(js),
        "num_anchors": n_anchor,
        "anchor_empty_ratio": (sum(a.strip() in ("", "#", "javascript:void(0)", "javascript:;")
                                   for a in p.anchors) / n_anchor) if n_anchor else 0,
        "anchor_external_ratio": (sum(_is_external(a, page_host) for a in p.anchors) / n_anchor)
        if n_anchor else 0,
        "resource_external_ratio": (sum(_is_external(r, page_host) for r in p.resources) / n_res)
        if n_res else 0,
        "favicon_external": int(_is_external(p.favicon, page_host)),
        "disables_right_click": int("contextmenu" in html_l or "event.button==2" in js.replace(" ", "")
                                    or "event.button===2" in js.replace(" ", "")),
        "has_onmouseover": int(p.event_attrs.get("onmouseover", 0) > 0),
        "has_popup": int("window.open" in js or "alert(" in js),
        "has_meta_refresh": int(p.meta_refresh),
        "uses_eval_or_unescape": int(any(k in js for k in ("eval(", "unescape(", "atob(", "fromcharcode"))),
        "mailto_in_form": int(any(a.lower().startswith("mailto:") for a in actions)),
    }


# --------------------------------------------------------------------------
# public API
# --------------------------------------------------------------------------
URL_FEATURE_NAMES = list(url_features("http://example.com").keys())


def extract_features(url: str, html: str | None = None) -> dict[str, float]:
    """Return the full feature dict. Content features are added iff `html` is not None."""
    feats = url_features(url)
    if html is not None:
        feats.update(html_features(html, url))
    return feats


def feature_names(with_html: bool) -> list[str]:
    return URL_FEATURE_NAMES + (HTML_FEATURE_NAMES if with_html else [])
