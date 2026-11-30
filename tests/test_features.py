"""Unit tests for the stdlib-only feature extractor.   python -m unittest discover -s tests"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from features import (HTML_FEATURE_NAMES, URL_FEATURE_NAMES, extract_features,  # noqa: E402
                      feature_names, split_host, url_features)


class UrlFeatureTests(unittest.TestCase):
    def test_ip_host(self):
        self.assertEqual(url_features("http://192.168.1.5/login.php")["has_ip_host"], 1)
        self.assertEqual(url_features("https://example.com")["has_ip_host"], 0)

    def test_https_flag_and_missing_scheme(self):
        self.assertEqual(url_features("https://example.com")["is_https"], 1)
        self.assertEqual(url_features("http://example.com")["is_https"], 0)
        self.assertEqual(url_features("example.com/a")["is_https"], 1)  # scheme-less defaults to https

    def test_brand_in_subdomain(self):
        self.assertEqual(url_features("http://paypal.secure-login.evil.xyz/a")["brand_in_subdomain"], 1)
        self.assertEqual(url_features("https://www.paypal.com/signin")["brand_in_subdomain"], 0)

    def test_suspicious_tld_shortener_at_punycode(self):
        self.assertEqual(url_features("http://a.b.xyz")["suspicious_tld"], 1)
        self.assertEqual(url_features("http://bit.ly/abc123")["is_shortener"], 1)
        self.assertEqual(url_features("http://google.com@evil.top/")["has_userinfo"], 1)
        self.assertEqual(url_features("http://xn--pple-43d.com")["has_punycode"], 1)

    def test_www_prefix_is_ignored(self):
        a, b = url_features("https://www.example.com/"), url_features("https://example.com/")
        self.assertEqual(a, b)
        self.assertEqual(url_features("https://www.paypal.evil.xyz/")["num_subdomains"], 1)

    def test_split_host_multipart_suffix(self):
        self.assertEqual(split_host("a.b.example.co.uk"), ("a.b", "example", "co.uk"))

    def test_malformed_inputs_do_not_crash(self):
        for u in ["", "http://", "http://[::1", "http://a.com:99999/", "   ", "%%%"]:
            self.assertEqual(set(url_features(u)), set(URL_FEATURE_NAMES))


class HtmlFeatureTests(unittest.TestCase):
    PHISH = ('<html><body><form action="https://evil.xyz/p.php"><input type="password"></form>'
             '<iframe src="http://x.xyz" width="0" height="0"></iframe>'
             '<script>document.addEventListener("contextmenu",e=>e.preventDefault())</script></body></html>')

    def test_phish_signals(self):
        f = extract_features("http://shop.example.com/", self.PHISH)
        self.assertEqual(f["num_password_inputs"], 1)
        self.assertEqual(f["form_action_external"], 1)
        self.assertEqual(f["hidden_iframe"], 1)
        self.assertEqual(f["disables_right_click"], 1)
        self.assertEqual(f["has_title"], 0)

    def test_internal_form_not_external(self):
        f = extract_features("http://a.com/", '<title>t</title><form action="/search"></form>')
        self.assertEqual(f["form_action_external"], 0)
        self.assertEqual(f["has_title"], 1)

    def test_feature_vector_shapes(self):
        self.assertEqual(list(extract_features("http://a.com").keys()), feature_names(False))
        self.assertEqual(list(extract_features("http://a.com", "").keys()), feature_names(True))
        self.assertEqual(len(feature_names(True)), len(URL_FEATURE_NAMES) + len(HTML_FEATURE_NAMES))

    def test_garbage_html_does_not_crash(self):
        extract_features("http://a.com", "<<<>>><form <input")


if __name__ == "__main__":
    unittest.main()

