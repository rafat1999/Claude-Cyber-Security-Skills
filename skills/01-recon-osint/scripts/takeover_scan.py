#!/usr/bin/env python3
"""
Subdomain Takeover Scanner — v4.0
Detects dangling CNAMEs and confirms subdomain takeover candidates
using fingerprints from can-i-take-over-xyz.

Repository: https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill
"""

import argparse
import json
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Tuple

try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
except ImportError:
    print("[!] 'requests' module required: pip install requests")
    sys.exit(1)

try:
    import dns.resolver
    import dns.exception
except ImportError:
    print("[!] 'dnspython' module required: pip install dnspython")
    sys.exit(1)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)

# Fingerprints from https://github.com/EdOverflow/can-i-take-over-xyz
# Format: { "service": { "cname_pattern": str, "fingerprint": str, "severity": "critical|high|medium" } }
TAKEOVER_FINGERPRINTS = [
    {"service": "AWS S3",           "cname": "s3-website",           "fingerprint": "NoSuchBucket",                             "severity": "critical"},
    {"service": "AWS S3",           "cname": "amazonaws.com",        "fingerprint": "NoSuchBucket",                             "severity": "critical"},
    {"service": "GitHub Pages",     "cname": "github.io",            "fingerprint": "There isn't a GitHub Pages site here",     "severity": "critical"},
    {"service": "Heroku",           "cname": "herokuapp.com",        "fingerprint": "No such app",                              "severity": "critical"},
    {"service": "Heroku",           "cname": "herokussl.com",        "fingerprint": "No such app",                              "severity": "critical"},
    {"service": "Fastly",           "cname": "fastly.net",           "fingerprint": "Fastly error: unknown domain",             "severity": "critical"},
    {"service": "Azure",            "cname": "azurewebsites.net",    "fingerprint": "404 Web Site not found",                   "severity": "high"},
    {"service": "Azure CDN",        "cname": "azureedge.net",        "fingerprint": "404 Not Found",                            "severity": "high"},
    {"service": "Azure Traffic",    "cname": "trafficmanager.net",   "fingerprint": "404",                                      "severity": "high"},
    {"service": "Shopify",          "cname": "myshopify.com",        "fingerprint": "Sorry, this shop is currently unavailable","severity": "high"},
    {"service": "Tumblr",           "cname": "tumblr.com",           "fingerprint": "There's nothing here",                    "severity": "high"},
    {"service": "Ghost",            "cname": "ghost.io",             "fingerprint": "The thing you were looking for is no longer here", "severity": "high"},
    {"service": "Pantheon",         "cname": "pantheonsite.io",      "fingerprint": "The gods are wise",                       "severity": "high"},
    {"service": "Unbounce",         "cname": "unbouncepages.com",    "fingerprint": "The requested URL was not found",          "severity": "medium"},
    {"service": "Zendesk",          "cname": "zendesk.com",          "fingerprint": "Help Center Closed",                      "severity": "medium"},
    {"service": "Freshdesk",        "cname": "freshdesk.com",        "fingerprint": "May be this is still fresh",              "severity": "medium"},
    {"service": "Statuspage.io",    "cname": "statuspage.io",        "fingerprint": "StatusPage.io — Page Not Found",          "severity": "medium"},
    {"service": "Cargo",            "cname": "cargo.site",           "fingerprint": "404 Not Found",                           "severity": "medium"},
    {"service": "Webflow",          "cname": "webflow.io",           "fingerprint": "The page you are looking for doesn't exist", "severity": "medium"},
    {"service": "Intercom",         "cname": "custom.intercom.help", "fingerprint": "This page is reserved",                   "severity": "medium"},
    {"service": "Netlify",          "cname": "netlify.app",          "fingerprint": "Not Found",                               "severity": "medium"},
    {"service": "WP Engine",        "cname": "wpengine.com",         "fingerprint": "The site you were looking for couldn't be found", "severity": "medium"},
]


class TakeoverScanner:
    """Subdomain takeover detection engine."""

    def __init__(self, threads: int = 20, timeout: int = 8):
        self.threads = threads
        self.timeout = timeout
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 5
        self.resolver.lifetime = 5
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; SecurityRecon/4.0)"
        })
        self.session.verify = False

    def _get_cname_chain(self, subdomain: str) -> Optional[str]:
        """Follow the full CNAME chain and return the final target, or None if no CNAME."""
        current = subdomain
        seen = set()
        while True:
            if current in seen:
                break
            seen.add(current)
            try:
                answers = self.resolver.resolve(current, "CNAME")
                current = str(list(answers)[0]).rstrip(".")
            except dns.resolver.NoAnswer:
                break  # current has no CNAME (A record instead)
            except Exception:
                break
        return current if current != subdomain else None

    def _match_fingerprint(self, cname_target: str) -> Optional[Dict]:
        """Return matching fingerprint entry if cname_target matches a known service."""
        if not cname_target:
            return None
        for fp in TAKEOVER_FINGERPRINTS:
            if fp["cname"] in cname_target:
                return fp
        return None

    def _is_dangling(self, cname_target: str) -> bool:
        """Check if the CNAME target itself resolves to an A record."""
        try:
            self.resolver.resolve(cname_target, "A")
            return False  # It resolves — not dangling
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return True
        except Exception:
            return False  # Conservative: assume not dangling on errors

    def _confirm_takeover(self, subdomain: str, fingerprint: Dict) -> bool:
        """
        Try to fetch the subdomain and check the response body for the known fingerprint.
        Returns True if the fingerprint is found (confirmed takeover candidate).
        """
        for scheme in ("https", "http"):
            try:
                url = f"{scheme}://{subdomain}"
                r = self.session.get(url, timeout=self.timeout, allow_redirects=True)
                if fingerprint["fingerprint"].lower() in r.text.lower():
                    return True
            except Exception:
                pass
        return False

    def scan_subdomain(self, subdomain: str) -> Optional[Dict]:
        """
        Full takeover check for one subdomain.
        Returns a finding dict if a takeover candidate is found, else None.
        """
        cname_target = self._get_cname_chain(subdomain)
        if not cname_target:
            return None  # No CNAME chain at all

        fp = self._match_fingerprint(cname_target)
        if not fp:
            return None  # Not a known vulnerable service

        dangling = self._is_dangling(cname_target)
        if not dangling:
            return None  # CNAME resolves — not dangling

        confirmed = self._confirm_takeover(subdomain, fp)

        finding = {
            "subdomain": subdomain,
            "cname_target": cname_target,
            "service": fp["service"],
            "severity": fp["severity"],
            "confirmed": confirmed,
            "fingerprint_matched": fp["fingerprint"],
            "status": "CONFIRMED" if confirmed else "CANDIDATE",
        }

        if confirmed:
            logger.warning(
                "[CONFIRMED] Takeover: %s → %s (%s) [%s]",
                subdomain, cname_target, fp["service"], fp["severity"].upper()
            )
        else:
            logger.info(
                "[CANDIDATE] Possible takeover: %s → %s (%s)",
                subdomain, cname_target, fp["service"]
            )

        return finding

    def scan(self, subdomains: List[str]) -> Dict:
        """Scan a list of subdomains for takeover candidates."""
        logger.info("=" * 60)
        logger.info("Subdomain Takeover Scan — %d targets", len(subdomains))
        logger.info("=" * 60)

        findings = []
        confirmed = []
        candidates = []

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.scan_subdomain, sub): sub for sub in subdomains}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    findings.append(result)
                    if result["confirmed"]:
                        confirmed.append(result)
                    else:
                        candidates.append(result)

        # Sort by severity
        sev_order = {"critical": 0, "high": 1, "medium": 2}
        findings.sort(key=lambda x: (sev_order.get(x["severity"], 3), x["subdomain"]))

        logger.info("=" * 60)
        logger.info("Confirmed takeovers: %d | Candidates: %d", len(confirmed), len(candidates))
        logger.info("=" * 60)

        return {
            "total_scanned": len(subdomains),
            "total_findings": len(findings),
            "confirmed_count": len(confirmed),
            "candidate_count": len(candidates),
            "findings": findings,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }


def load_subdomains_from_file(path: str) -> List[str]:
    """Load subdomains from either a JSON (subdomain_enum output) or plain text file."""
    with open(path) as f:
        content = f.read().strip()

    try:
        data = json.loads(content)
        # Handle subdomain_enum.py output format
        if isinstance(data, dict) and "subdomains" in data:
            return data["subdomains"]
        elif isinstance(data, list):
            return [str(s) for s in data]
    except json.JSONDecodeError:
        pass

    # Plain text: one subdomain per line
    return [line.strip() for line in content.splitlines() if line.strip() and not line.startswith("#")]


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain Takeover Scanner v4.0",
        epilog="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--input", "-i", help="JSON file from subdomain_enum.py")
    group.add_argument("--domains-file", "-f", help="Plain text file of subdomains (one per line)")
    parser.add_argument("--output", "-o", help="Output JSON file")
    parser.add_argument("--threads", "-t", type=int, default=20, help="Thread count (default: 20)")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    source = args.input or args.domains_file
    subdomains = load_subdomains_from_file(source)
    logger.info("Loaded %d subdomains from %s", len(subdomains), source)

    scanner = TakeoverScanner(threads=args.threads)
    results = scanner.scan(subdomains)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        logger.info("Results saved to %s", args.output)
    else:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
