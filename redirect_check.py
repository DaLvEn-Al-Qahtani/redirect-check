#!/usr/bin/env python3
"""redirect-check: test URL parameters for open-redirect vulnerabilities (authorized testing)."""
import argparse
import sys
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

EVIL = "https://evil-redirect-test.example"
PAYLOADS = [
    EVIL,
    "//evil-redirect-test.example",
    "/\\evil-redirect-test.example",
    "https:evil-redirect-test.example",
    f"{EVIL}%2F%2E%2E",
]
REDIRECT_PARAMS = ["url", "next", "redirect", "redirect_uri", "return", "returnUrl",
                   "dest", "destination", "continue", "r", "u", "goto", "target"]


def test(url, param, payload, timeout, ua):
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)
    qs[param] = [payload]
    test_url = urlunparse(parsed._replace(query=urlencode(qs, doseq=True)))
    try:
        r = requests.get(test_url, timeout=timeout, allow_redirects=False,
                         headers={"User-Agent": ua})
    except requests.RequestException:
        return None
    loc = r.headers.get("Location", "")
    if r.is_redirect and ("evil-redirect-test.example" in loc):
        return {"param": param, "payload": payload, "status": r.status_code, "location": loc}
    return None


def main():
    ap = argparse.ArgumentParser(description="Detect open-redirect vulnerabilities")
    ap.add_argument("url", help="URL to test; existing params are probed, "
                                 "or common redirect params are appended")
    ap.add_argument("--timeout", type=int, default=8)
    ap.add_argument("--ua", default="redirect-check/1.0")
    a = ap.parse_args()
    url = a.url if a.url.startswith("http") else "https://" + a.url
    existing = list(parse_qs(urlparse(url).query, keep_blank_values=True).keys())
    params = existing or REDIRECT_PARAMS
    print(f"\n  Target: {url}")
    print(f"  Testing params: {', '.join(params)}\n")
    vulns = []
    for p in params:
        for payload in PAYLOADS:
            res = test(url, p, payload, a.timeout, a.ua)
            if res:
                print(f"  [VULN] '{p}' redirects to attacker URL\n"
                      f"         payload: {payload}\n"
                      f"         -> {res['status']} Location: {res['location']}")
                vulns.append(res)
                break
    if not vulns:
        print("  [ OK ] No open redirect detected.")
    sys.exit(1 if vulns else 0)


if __name__ == "__main__":
    main()
