#!/usr/bin/env python3
"""
Technology Fingerprinting Tool — v4.0
Identifies web technologies, frameworks, WAFs, CDNs, and performs
favicon hash computation for Shodan pivoting and source map detection.

Repository: https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill
"""

import argparse
import base64
import hashlib
import json
import logging
import re
import sys
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse, urljoin

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    print("[!] 'requests' module required: pip install requests")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


TECH_SIGNATURES = {
    "cms": {
        "WordPress":  [r"wp-content", r"wp-includes", r"wp-json", r"/xmlrpc\.php"],
        "Joomla":     [r"/media/jui/", r"com_content", r"/administrator/"],
        "Drupal":     [r"Drupal\.settings", r"drupal\.js", r"/sites/default/"],
        "Magento":    [r"Mage\.Cookies", r"/skin/frontend/", r"magento"],
        "Shopify":    [r"cdn\.shopify\.com", r"shopify\.com"],
        "Ghost":      [r"ghost\.js", r"content/themes/casper"],
        "Strapi":     [r"/strapi/", r"__strapi__"],
    },
    "frameworks": {
        "React":      [r"react\.production\.min\.js", r"_reactRootContainer", r"__NEXT_DATA__"],
        "Angular":    [r"ng-version", r"angular\.js", r"ng-app"],
        "Vue.js":     [r"vue\.js", r"vue\.min\.js", r"__vue__"],
        "Svelte":     [r"__svelte", r"svelte-"],
        "jQuery":     [r"jquery[\.-]", r"jQuery"],
        "Bootstrap":  [r"bootstrap\.min\.(css|js)", r"bootstrap\.bundle"],
        "Django":     [r"csrfmiddlewaretoken", r"__admin_media_prefix__"],
        "Laravel":    [r"laravel_session", r"csrf-token.*Laravel"],
        "Rails":      [r"csrf-param", r"rails-ujs", r"turbolinks"],
        "Express":    [r"X-Powered-By.*Express"],
        "ASP.NET":    [r"__VIEWSTATE", r"__EVENTVALIDATION", r"asp\.net"],
        "FastAPI":    [r"FastAPI", r"/openapi\.json", r"swagger-ui.*FastAPI"],
        "Spring":     [r"JSESSIONID", r"X-Application-Context"],
    },
    "servers": {
        "Nginx":      [r"nginx"],
        "Apache":     [r"Apache"],
        "IIS":        [r"Microsoft-IIS"],
        "LiteSpeed":  [r"LiteSpeed"],
        "Caddy":      [r"Caddy"],
        "Gunicorn":   [r"gunicorn"],
    },
    "waf": {
        "Cloudflare":  [r"cf-ray", r"__cfduid", r"cloudflare"],
        "AWS WAF":     [r"x-amzn-requestid", r"awswaf"],
        "Akamai":      [r"akamai", r"x-akamai"],
        "Sucuri":      [r"sucuri", r"x-sucuri"],
        "ModSecurity": [r"mod_security", r"NOYB"],
        "Imperva":     [r"incap_ses", r"visid_incap", r"imperva"],
        "F5 BIG-IP":   [r"BigIP", r"TS[a-f0-9]{8}="],
    },
}

# Common paths to probe for information disclosure
PROBE_PATHS = [
    "/.git/HEAD",
    "/.env",
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/api/v1",
    "/api/v2",
    "/graphql",
    "/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/.DS_Store",
    "/wp-config.php.bak",
    "/backup.sql",
    "/phpinfo.php",
]


def _mmh3_hash(data: bytes) -> int:
    """
    Murmurhash3 (32-bit) — matches Shodan's favicon hash algorithm.
    Implemented without external dependency.
    """
    import struct

    def _fmix(h: int) -> int:
        h ^= h >> 16
        h = (h * 0x85EBCA6B) & 0xFFFFFFFF
        h ^= h >> 13
        h = (h * 0xC2B2AE35) & 0xFFFFFFFF
        h ^= h >> 16
        return h

    length = len(data)
    nblocks = length // 4
    h1 = 0  # seed = 0

    c1, c2 = 0xCC9E2D51, 0x1B873593

    for block_start in range(0, nblocks * 4, 4):
        k1 = struct.unpack("<I", data[block_start:block_start + 4])[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = ((h1 * 5) + 0xE6546B64) & 0xFFFFFFFF

    tail = data[nblocks * 4:]
    k1 = 0
    tail_size = length & 3
    if tail_size >= 3:
        k1 ^= tail[2] << 16
    if tail_size >= 2:
        k1 ^= tail[1] << 8
    if tail_size >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 = _fmix(h1)

    # Return as signed 32-bit int (Shodan convention)
    if h1 >= 0x80000000:
        h1 -= 0x100000000
    return h1


class TechFingerprinter:
    """Web technology fingerprinting engine with favicon hash and source-map detection."""

    def __init__(self, timeout: int = 10, compute_favicon_hash: bool = False):
        self.timeout = timeout
        self.compute_favicon_hash = compute_favicon_hash
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        })
        self.session.verify = False

    def fingerprint(self, url: str) -> Dict[str, Any]:
        """Perform full technology fingerprinting on a URL."""
        logger.info("[Fingerprint] Analyzing: %s", url)
        if not url.startswith(("http://", "https://")):
            url = f"https://{url}"

        result: Dict[str, Any] = {
            "url": url,
            "technologies": {},
            "headers": {},
            "ssl": {},
            "security_headers": {},
            "information_disclosure": [],
            "source_maps": [],
        }

        try:
            response = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            result["status_code"] = response.status_code
            result["final_url"] = response.url
            result["headers"] = dict(response.headers)

            result["technologies"]["server"] = self._detect_server(response)
            result["technologies"]["cms"] = self._detect_cms(response)
            result["technologies"]["frameworks"] = self._detect_frameworks(response)
            result["technologies"]["waf"] = self._detect_waf(response)
            result["technologies"]["cdn"] = self._detect_cdn(response)
            result["technologies"]["analytics"] = self._detect_analytics(response)
            result["security_headers"] = self._analyze_security_headers(response)
            result["ssl"] = self._analyze_ssl(url)
            result["information_disclosure"] = self._probe_disclosure(url)
            result["source_maps"] = self._detect_source_maps(response)

            if self.compute_favicon_hash:
                result["favicon"] = self._compute_favicon_hash(url)

        except requests.exceptions.SSLError:
            result["error"] = "SSL Error"
        except requests.exceptions.ConnectionError:
            result["error"] = "Connection failed"
        except Exception as e:
            result["error"] = str(e)

        result["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return result

    def _detect_server(self, response: requests.Response) -> List[str]:
        servers = []
        server_header = response.headers.get("Server", "")
        powered_by = response.headers.get("X-Powered-By", "")
        for name, patterns in TECH_SIGNATURES["servers"].items():
            for pattern in patterns:
                if re.search(pattern, server_header, re.I) or re.search(pattern, powered_by, re.I):
                    servers.append(name)
                    break
        if server_header and not servers:
            servers.append(f"Unknown ({server_header})")
        if powered_by:
            servers.append(f"Powered-By: {powered_by}")
        return servers

    def _detect_cms(self, response: requests.Response) -> List[str]:
        body = response.text
        return [
            name for name, patterns in TECH_SIGNATURES["cms"].items()
            if any(re.search(p, body, re.I) for p in patterns)
        ]

    def _detect_frameworks(self, response: requests.Response) -> List[str]:
        combined = response.text + str(response.headers)
        return [
            name for name, patterns in TECH_SIGNATURES["frameworks"].items()
            if any(re.search(p, combined, re.I) for p in patterns)
        ]

    def _detect_waf(self, response: requests.Response) -> List[str]:
        combined = str(response.headers).lower() + str(response.cookies.get_dict()).lower()
        return [
            name for name, patterns in TECH_SIGNATURES["waf"].items()
            if any(re.search(p, combined, re.I) for p in patterns)
        ]

    def _detect_cdn(self, response: requests.Response) -> List[str]:
        cdns = []
        h = response.headers
        if "cf-ray" in h or "cf-cache-status" in h:
            cdns.append("Cloudflare")
        if "x-amz-cf-id" in h:
            cdns.append("AWS CloudFront")
        if "x-fastly-request-id" in h:
            cdns.append("Fastly")
        if "x-cdn" in h:
            cdns.append(h["x-cdn"])
        if "x-vercel-id" in h:
            cdns.append("Vercel")
        return cdns

    def _detect_analytics(self, response: requests.Response) -> List[str]:
        body = response.text
        patterns = {
            "Google Analytics":    [r"google-analytics\.com", r"gtag\(", r"UA-\d+"],
            "Google Tag Manager":  [r"googletagmanager\.com", r"GTM-"],
            "Facebook Pixel":      [r"connect\.facebook\.net", r"fbq\("],
            "Hotjar":              [r"hotjar\.com", r"hj\("],
            "Segment":             [r"segment\.com/analytics", r"analytics\.identify"],
            "Mixpanel":            [r"mixpanel\.com", r"mixpanel\.track"],
        }
        return [
            name for name, pats in patterns.items()
            if any(re.search(p, body, re.I) for p in pats)
        ]

    def _analyze_security_headers(self, response: requests.Response) -> Dict[str, Any]:
        headers = response.headers
        important = {
            "Strict-Transport-Security": "HSTS — Enforces HTTPS",
            "Content-Security-Policy": "CSP — Prevents XSS",
            "X-Content-Type-Options": "Prevents MIME sniffing",
            "X-Frame-Options": "Prevents clickjacking",
            "Referrer-Policy": "Controls referrer leakage",
            "Permissions-Policy": "Controls browser features",
            "Cross-Origin-Opener-Policy": "COOP — Isolates browsing context",
            "Cross-Origin-Resource-Policy": "CORP — Controls resource sharing",
        }
        present = {}
        missing = []
        for header, desc in important.items():
            val = headers.get(header)
            if val:
                present[header] = {"value": val, "description": desc}
            else:
                missing.append({"header": header, "description": desc})

        score = len(present)
        return {
            "present": present,
            "missing": missing,
            "score": score,
            "score_percent": round((score / len(important)) * 100, 1),
        }

    def _analyze_ssl(self, url: str) -> Dict[str, str]:
        parsed = urlparse(url)
        if parsed.scheme != "https":
            return {"tls": "Not using HTTPS"}
        return {"tls": "HTTPS enabled", "host": parsed.hostname}

    def _probe_disclosure(self, base_url: str) -> List[Dict[str, Any]]:
        """Probe common paths for information disclosure."""
        findings = []
        for path in PROBE_PATHS:
            try:
                url = urljoin(base_url, path)
                r = self.session.get(url, timeout=5, allow_redirects=False)
                if r.status_code == 200 and len(r.content) > 10:
                    findings.append({
                        "path": path,
                        "status": r.status_code,
                        "size": len(r.content),
                        "content_type": r.headers.get("Content-Type", ""),
                    })
                    logger.warning("[Disclosure] Exposed: %s%s (%d bytes)", base_url, path, len(r.content))
            except Exception:
                pass
        return findings

    def _detect_source_maps(self, response: requests.Response) -> List[str]:
        """Find JavaScript source map references which may expose internal paths."""
        maps = []
        # Look for X-SourceMap header
        src_map_header = response.headers.get("X-SourceMap") or response.headers.get("SourceMap")
        if src_map_header:
            maps.append(f"Header: {src_map_header}")

        # Scan HTML for script tags pointing to .js files
        js_urls = re.findall(r'src=["\']([^"\']+\.js)["\']', response.text, re.I)
        for js_url in js_urls[:10]:  # Check first 10 JS files
            try:
                full_url = urljoin(response.url, js_url)
                r = self.session.head(full_url + ".map", timeout=3, allow_redirects=False)
                if r.status_code == 200:
                    maps.append(f"Source map: {full_url}.map")
                    logger.warning("[SourceMap] Found: %s.map", full_url)
            except Exception:
                pass

        return maps

    def _compute_favicon_hash(self, base_url: str) -> Dict[str, Any]:
        """
        Download favicon and compute mmh3 hash for Shodan pivoting.
        Shodan query: http.favicon.hash:<hash>
        """
        favicon_url = urljoin(base_url, "/favicon.ico")
        try:
            r = self.session.get(favicon_url, timeout=5)
            if r.status_code == 200 and r.content:
                # Shodan uses base64-encoded content for hashing
                encoded = base64.encodebytes(r.content)
                fav_hash = _mmh3_hash(encoded)
                shodan_query = f"http.favicon.hash:{fav_hash}"
                logger.info("[Favicon] Hash: %d | Shodan: %s", fav_hash, shodan_query)
                return {
                    "url": favicon_url,
                    "size": len(r.content),
                    "mmh3_hash": fav_hash,
                    "shodan_query": shodan_query,
                    "shodan_url": f"https://www.shodan.io/search?query={shodan_query}",
                }
        except Exception as e:
            logger.debug("[Favicon] Error: %s", e)
        return {"url": favicon_url, "error": "Could not retrieve favicon"}


def main():
    parser = argparse.ArgumentParser(
        description="Technology Fingerprinting Tool v4.0",
        epilog="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill",
    )
    parser.add_argument("--url", "-u", help="Single URL to fingerprint")
    parser.add_argument("--urls", "-U", help="File with list of URLs (one per line)")
    parser.add_argument("--output", "-o", help="Output file (JSON)")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout (default: 10)")
    parser.add_argument("--favicon-hash", action="store_true", help="Compute favicon mmh3 hash for Shodan pivoting")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if not args.url and not args.urls:
        parser.error("Either --url or --urls is required")

    fingerprinter = TechFingerprinter(timeout=args.timeout, compute_favicon_hash=args.favicon_hash)

    if args.url:
        results = fingerprinter.fingerprint(args.url)
    else:
        with open(args.urls) as f:
            urls = [line.strip() for line in f if line.strip()]
        results = [fingerprinter.fingerprint(u) for u in urls]

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        logger.info("Results saved to %s", args.output)
    else:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
