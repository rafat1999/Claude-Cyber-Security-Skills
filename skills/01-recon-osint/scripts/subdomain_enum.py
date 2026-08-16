#!/usr/bin/env python3
"""
Subdomain Enumeration Tool — v4.0
Discovers subdomains via CT logs, DNS brute-force, and permutation generation.
Tracks dangling CNAMEs for takeover detection.

Repository: https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill
"""

import argparse
import json
import logging
import socket
import sys
import time
import itertools
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin

try:
    import requests
except ImportError:
    print("[!] 'requests' module required: pip install requests")
    sys.exit(1)

try:
    import dns.resolver
    import dns.query
    import dns.zone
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

# Permutation templates applied to discovered subdomains to generate candidates
PERMUTATION_AFFIXES = [
    "dev", "staging", "prod", "uat", "qa", "test",
    "old", "new", "v2", "v3", "backup", "bak",
    "api", "app", "web", "cdn", "static", "assets",
    "internal", "int", "ext", "corp", "dmz",
    "us", "eu", "ap", "us-east", "us-west",
]


class SubdomainEnumerator:
    """Multi-method subdomain enumeration engine with permutation and CNAME tracking."""

    def __init__(
        self,
        domain: str,
        threads: int = 20,
        timeout: int = 5,
        nameserver: Optional[str] = None,
    ):
        self.domain = domain.lower().strip()
        self.threads = threads
        self.timeout = timeout
        self.discovered: Set[str] = set()
        self.resolved: Dict[str, List[str]] = {}
        self.cnames: Dict[str, str] = {}          # subdomain → final CNAME target
        self.wildcard_ips: Set[str] = set()
        self.resolver = dns.resolver.Resolver()
        if nameserver:
            self.resolver.nameservers = [nameserver]
        self.resolver.timeout = timeout
        self.resolver.lifetime = timeout
        self.session = requests.Session()
        self.session.headers.update(
            {"User-Agent": "Mozilla/5.0 (compatible; SecurityRecon/4.0)"}
        )

    # ------------------------------------------------------------------
    # Passive enumeration
    # ------------------------------------------------------------------

    def enumerate_ct_logs(self) -> Set[str]:
        """Query Certificate Transparency logs via crt.sh."""
        logger.info("[CT Logs] Querying crt.sh for %s", self.domain)
        subdomains: Set[str] = set()
        try:
            url = f"https://crt.sh/?q=%.{self.domain}&output=json"
            response = self.session.get(url, timeout=self.timeout * 4)
            if response.status_code == 200:
                for entry in response.json():
                    for sub in entry.get("name_value", "").split("\n"):
                        sub = sub.strip().lower()
                        if sub.endswith(f".{self.domain}") and "*" not in sub:
                            subdomains.add(sub)
                logger.info("[CT Logs] Found %d subdomains", len(subdomains))
        except Exception as e:
            logger.warning("[CT Logs] Error: %s", e)
        return subdomains

    def enumerate_dns_records(self) -> Set[str]:
        """Extract subdomains from standard DNS records."""
        logger.info("[DNS Records] Enumerating DNS records for %s", self.domain)
        subdomains: Set[str] = set()
        for rtype in ["A", "AAAA", "MX", "NS", "CNAME", "TXT", "SOA", "SRV"]:
            try:
                for answer in self.resolver.resolve(self.domain, rtype):
                    text = str(answer).lower().rstrip(".")
                    if self.domain in text and text != self.domain:
                        subdomains.add(text)
            except Exception:
                pass
        logger.info("[DNS Records] Found %d subdomains", len(subdomains))
        return subdomains

    def check_zone_transfer(self) -> Set[str]:
        """Attempt zone transfer (AXFR) on all discovered nameservers."""
        logger.info("[AXFR] Attempting zone transfer for %s", self.domain)
        subdomains: Set[str] = set()
        try:
            ns_answers = self.resolver.resolve(self.domain, "NS")
            for ns in ns_answers:
                ns_host = str(ns).rstrip(".")
                try:
                    zone = dns.zone.from_xfr(
                        dns.query.xfr(ns_host, self.domain, timeout=self.timeout)
                    )
                    for name in zone.nodes:
                        sub = f"{name}.{self.domain}".lower()
                        if sub != f"@.{self.domain}":
                            subdomains.add(sub)
                    logger.warning("[AXFR] Zone transfer SUCCESSFUL on %s — %d records", ns_host, len(subdomains))
                except Exception:
                    logger.debug("[AXFR] Refused by %s", ns_host)
        except Exception as e:
            logger.debug("[AXFR] NS lookup error: %s", e)
        return subdomains

    # ------------------------------------------------------------------
    # Active enumeration
    # ------------------------------------------------------------------

    def detect_wildcard(self) -> bool:
        """Detect wildcard DNS and collect wildcard IPs for filtering."""
        for _ in range(3):
            rand = f"definitely-not-real-{int(time.time())}.{self.domain}"
            try:
                answers = self.resolver.resolve(rand, "A")
                self.wildcard_ips.update(str(r) for r in answers)
            except Exception:
                pass
        if self.wildcard_ips:
            logger.warning("[Wildcard] Wildcard DNS detected! IPs: %s", self.wildcard_ips)
            return True
        return False

    def generate_permutations(self, known_subs: Set[str]) -> Set[str]:
        """Generate subdomain candidates by permuting known labels with common affixes."""
        logger.info("[Permutation] Generating permutations from %d known subs", len(known_subs))
        candidates: Set[str] = set()
        labels = set()
        for sub in known_subs:
            # Extract the leftmost label (e.g. "api" from "api.example.com")
            label = sub.replace(f".{self.domain}", "").split(".")[0]
            labels.add(label)

        for label, affix in itertools.product(labels, PERMUTATION_AFFIXES):
            candidates.add(f"{label}-{affix}.{self.domain}")
            candidates.add(f"{affix}-{label}.{self.domain}")
            candidates.add(f"{label}.{affix}.{self.domain}")

        # Also add bare affixes
        for affix in PERMUTATION_AFFIXES:
            candidates.add(f"{affix}.{self.domain}")

        # Remove already-discovered ones
        candidates -= self.discovered
        logger.info("[Permutation] Generated %d new candidates", len(candidates))
        return candidates

    def _resolve_with_cname(self, subdomain: str) -> Optional[Tuple[str, List[str], Optional[str]]]:
        """
        Resolve subdomain → (subdomain, [IPs], cname_target|None).
        Tracks CNAME chains to detect dangling records.
        """
        try:
            # Attempt A resolution (follows CNAMEs automatically)
            answers = self.resolver.resolve(subdomain, "A")
            ips = [str(r) for r in answers]

            # Filter wildcard IPs
            if self.wildcard_ips and set(ips) <= self.wildcard_ips:
                return None

            # Try to capture CNAME chain
            cname_target = None
            try:
                cname_answers = self.resolver.resolve(subdomain, "CNAME")
                cname_target = str(list(cname_answers)[0]).rstrip(".")
            except Exception:
                pass

            return subdomain, ips, cname_target
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers):
            return None
        except dns.exception.Timeout:
            return None
        except Exception as e:
            logger.debug("[Resolve] %s error: %s", subdomain, e)
            return None

    def _check_dangling_cname(self, subdomain: str) -> Optional[Tuple[str, str]]:
        """
        Check if a subdomain has a CNAME that points to a non-resolving host
        (potential takeover candidate).
        Returns (subdomain, cname_target) if dangling, else None.
        """
        try:
            cname_answers = self.resolver.resolve(subdomain, "CNAME")
            cname_target = str(list(cname_answers)[0]).rstrip(".")
            # Now check if the CNAME target itself resolves
            try:
                self.resolver.resolve(cname_target, "A")
                return None  # CNAME resolves fine
            except Exception:
                return subdomain, cname_target  # Dangling!
        except Exception:
            return None

    def bruteforce(self, wordlist_path: str) -> Set[str]:
        """Brute-force subdomain enumeration from wordlist."""
        logger.info("[Brute] Loading wordlist: %s", wordlist_path)
        try:
            with open(wordlist_path, "r") as f:
                words = [
                    line.strip().lower()
                    for line in f
                    if line.strip() and not line.startswith("#")
                ]
        except FileNotFoundError:
            logger.error("[Brute] Wordlist not found: %s", wordlist_path)
            return set()

        candidates = [f"{w}.{self.domain}" for w in words]
        logger.info("[Brute] Testing %d candidates with %d threads", len(candidates), self.threads)
        return self._resolve_batch(candidates)

    def _resolve_batch(self, candidates: List[str]) -> Set[str]:
        """Resolve a batch of subdomain candidates, populate self.resolved and self.cnames."""
        found: Set[str] = set()
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._resolve_with_cname, c): c for c in candidates}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    sub, ips, cname = result
                    found.add(sub)
                    self.resolved[sub] = ips
                    if cname:
                        self.cnames[sub] = cname
                    logger.info("[Found] %s → %s%s", sub, ", ".join(ips),
                                f" (CNAME: {cname})" if cname else "")
        return found

    def scan_dangling_cnames(self, candidates: Set[str]) -> Dict[str, str]:
        """Scan unresolved subdomains for dangling CNAMEs (takeover candidates)."""
        logger.info("[Takeover] Scanning for dangling CNAMEs on %d unresolved subs", len(candidates))
        dangling: Dict[str, str] = {}
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self._check_dangling_cname, c): c for c in candidates}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    sub, cname = result
                    dangling[sub] = cname
                    logger.warning("[Takeover] Dangling CNAME: %s → %s", sub, cname)
        return dangling

    # ------------------------------------------------------------------
    # Pipeline
    # ------------------------------------------------------------------

    def run(
        self,
        wordlist: Optional[str] = None,
        passive_only: bool = False,
        permutations: bool = False,
    ) -> Dict:
        logger.info("=" * 60)
        logger.info("Subdomain Enumeration v4.0: %s", self.domain)
        logger.info("=" * 60)

        has_wildcard = self.detect_wildcard()

        # Passive phase
        ct_subs = self.enumerate_ct_logs()
        self.discovered.update(ct_subs)
        self.discovered.update(self.enumerate_dns_records())
        self.discovered.update(self.check_zone_transfer())

        # Active phase
        if not passive_only:
            if wordlist:
                self.discovered.update(self.bruteforce(wordlist))

            if permutations and ct_subs:
                perm_candidates = self.generate_permutations(ct_subs)
                self.discovered.update(self._resolve_batch(list(perm_candidates)))

        # Resolve all undiscovered candidates
        unresolved = self.discovered - set(self.resolved.keys())
        if unresolved:
            self._resolve_batch(list(unresolved))

        # Dangling CNAME check on unresolved subs
        truly_unresolved = self.discovered - set(self.resolved.keys())
        dangling_cnames = self.scan_dangling_cnames(truly_unresolved)

        results = {
            "domain": self.domain,
            "version": "4.0.0",
            "wildcard_detected": has_wildcard,
            "wildcard_ips": list(self.wildcard_ips),
            "total_discovered": len(self.discovered),
            "total_resolved": len(self.resolved),
            "total_takeover_candidates": len(dangling_cnames),
            "subdomains": sorted(self.discovered),
            "resolved": {k: v for k, v in sorted(self.resolved.items())},
            "cnames": self.cnames,
            "dangling_cnames": dangling_cnames,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        logger.info("=" * 60)
        logger.info("Total discovered: %d | Resolved: %d | Takeover candidates: %d",
                    len(self.discovered), len(self.resolved), len(dangling_cnames))
        logger.info("=" * 60)

        return results


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain Enumeration Tool v4.0 — Passive, Active & Permutation Discovery",
        epilog="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill",
    )
    parser.add_argument("--domain", "-d", required=True, help="Target domain")
    parser.add_argument("--wordlist", "-w", help="Wordlist for brute-force")
    parser.add_argument("--output", "-o", help="Output JSON file")
    parser.add_argument("--threads", "-t", type=int, default=20, help="Thread count (default: 20)")
    parser.add_argument("--timeout", type=int, default=5, help="DNS timeout in seconds (default: 5)")
    parser.add_argument("--nameserver", "-n", help="Custom DNS nameserver")
    parser.add_argument("--passive-only", action="store_true", help="Only passive methods")
    parser.add_argument("--permutations", action="store_true", help="Generate permutation candidates from discovered subs")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    enumerator = SubdomainEnumerator(
        domain=args.domain,
        threads=args.threads,
        timeout=args.timeout,
        nameserver=args.nameserver,
    )

    results = enumerator.run(
        wordlist=args.wordlist,
        passive_only=args.passive_only,
        permutations=args.permutations,
    )

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        logger.info("Results saved to %s", args.output)
    else:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
