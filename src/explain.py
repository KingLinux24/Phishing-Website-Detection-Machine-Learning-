"""Turn raw features into short, human-readable red flags for the UI (stdlib only)."""
from __future__ import annotations


def explain(f: dict, has_html: bool) -> list[dict]:
    """Return [{'level': 'bad'|'warn'|'good', 'text': str}, ...] sorted by severity."""
    out: list[tuple[str, str]] = []
    add = lambda lvl, txt: out.append((lvl, txt))  # noqa: E731

    if f["has_ip_host"]:
        add("bad", "Uses a raw IP address instead of a domain name")
    if f["has_userinfo"] or f["num_at"]:
        add("bad", "Contains “@”, which can hide the real destination")
    if f["brand_in_subdomain"]:
        add("bad", "Brand name appears in a subdomain (possible impersonation)")
    elif f["brand_in_domain_not_exact"]:
        add("warn", "Domain contains a well-known brand name (look-alike?)")
    if f["suspicious_tld"]:
        add("bad", "Uses a top-level domain frequently abused by phishers")
    if f["is_shortener"]:
        add("bad", "URL shortener hides the final destination")
    if f["has_punycode"]:
        add("bad", "Punycode (xn--) domain, possible look-alike characters")
    if f["keyword_in_host"]:
        add("warn", "Domain contains words like “login”, “secure” or “verify”")
    elif f["num_keywords"] >= 3:
        add("warn", f"{int(f['num_keywords'])} sensitive keywords in the URL")
    if f["num_subdomains"] >= 3:
        add("warn", f"Unusually many subdomains ({int(f['num_subdomains'])})")
    if f["host_hyphens"] >= 3:
        add("warn", "Many hyphens in the domain name")
    if f["url_length"] > 75:
        add("warn", f"Very long URL ({int(f['url_length'])} characters)")
    if f["double_slash_in_path"]:
        add("warn", "Double slash in the path (possible redirect trick)")
    if f["non_standard_port"]:
        add("warn", "Uses a non-standard port")
    if f["is_https"]:
        add("good", "Uses HTTPS (note: many phishing sites do too)")
    else:
        add("warn", "Not using HTTPS")

    if has_html:
        if f["num_password_inputs"] and f["form_action_external"]:
            add("bad", "Password form submits data to a different website")
        elif f["num_password_inputs"] and f["form_action_empty"]:
            add("warn", "Password form with an empty or placeholder action")
        if f["hidden_iframe"]:
            add("bad", "Hidden iframe embedded in the page")
        if f["disables_right_click"]:
            add("warn", "Page tries to disable right-click")
        if f["uses_eval_or_unescape"]:
            add("warn", "Obfuscated JavaScript (eval / unescape / atob)")
        if f["has_onmouseover"]:
            add("warn", "Uses onmouseover handlers (can fake the status bar)")
        if not f["has_title"]:
            add("warn", "Page has no title")
        if f["resource_external_ratio"] > 0.6:
            add("warn", "Most images/scripts are loaded from other sites")
        if not f["num_password_inputs"]:
            add("good", "No password field found on the page")

    if f["url_length"] < 60 and f["num_keywords"] == 0 and not f["has_ip_host"] and not f["suspicious_tld"]:
        add("good", "Short, clean URL structure")

    order = {"bad": 0, "warn": 1, "good": 2}
    out.sort(key=lambda t: order[t[0]])
    return [{"level": l, "text": t} for l, t in out]

