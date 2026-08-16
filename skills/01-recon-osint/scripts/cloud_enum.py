#!/usr/bin/env python3
"""
Cloud Asset Enumeration Tool — v4.0
Discovers public S3, GCS, and Azure Blob storage by permuting the
organization name. Optionally maps ASN to cloud CIDR attribution.

Repository: https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill
"""

import argparse
import json
import logging
import re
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

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger(__name__)


def _name_variants(org: str, domain: Optional[str] = None) -> List[str]:
    """
    Generate bucket/storage name candidates from org name and domain.
    Applies lowercasing, hyphenation, and common suffix/prefix patterns.
    """
    base = org.lower().replace(" ", "").replace(".", "").replace("-", "")
    hyphened = org.lower().replace(" ", "-").replace(".", "-")
    domain_label = domain.split(".")[0].lower() if domain else None

    seeds = {base, hyphened}
    if domain_label and domain_label != base:
        seeds.add(domain_label)

    affixes = [
        "", "-backup", "-bak", "-dev", "-staging", "-prod", "-uat",
        "-assets", "-media", "-static", "-cdn", "-files", "-data",
        "-logs", "-exports", "-uploads", "-images", "-public",
        "-internal", "-private", "-archive", "-temp",
        ".com", ".net", ".io",
    ]
    prefixes = ["", "www.", "dev.", "prod.", "staging.", "backup.", "cdn."]

    candidates = set()
    for seed in seeds:
        for affix in affixes:
            candidates.add(f"{seed}{affix}")
        for prefix in prefixes:
            candidates.add(f"{prefix}{seed}")

    # Remove obviously invalid names (< 3 chars, non-alphanumeric except hyphens/dots)
    valid = {c for c in candidates if len(c) >= 3 and re.match(r'^[a-z0-9][a-z0-9\-\.]{1,61}[a-z0-9]$', c)}
    return sorted(valid)


class CloudEnumerator:
    """Enumerate public cloud storage buckets across AWS S3, GCS, and Azure Blob."""

    def __init__(self, threads: int = 30, timeout: int = 8):
        self.threads = threads
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "Mozilla/5.0 (compatible; SecurityRecon/4.0)"})

    # ------------------------------------------------------------------
    # AWS S3
    # ------------------------------------------------------------------

    def check_s3(self, bucket: str) -> Optional[Dict]:
        """Check S3 bucket status: listable, accessible (403), or not found."""
        urls = [
            f"https://{bucket}.s3.amazonaws.com",
            f"https://s3.amazonaws.com/{bucket}",
        ]
        for url in urls:
            try:
                r = self.session.get(url, timeout=self.timeout)
                if r.status_code == 404 and "NoSuchBucket" in r.text:
                    return None  # Doesn't exist
                if r.status_code == 200 and "<ListBucketResult" in r.text:
                    obj_count = r.text.count("<Key>")
                    logger.warning("[S3] LISTABLE: %s (%d objects visible)", bucket, obj_count)
                    return {"name": bucket, "service": "AWS S3", "url": url,
                            "status": "LISTABLE", "object_count": obj_count, "severity": "critical"}
                if r.status_code == 403:
                    logger.info("[S3] EXISTS (403): %s", bucket)
                    return {"name": bucket, "service": "AWS S3", "url": url,
                            "status": "EXISTS_NO_ACCESS", "severity": "info"}
            except Exception:
                pass
        return None

    # ------------------------------------------------------------------
    # Google Cloud Storage
    # ------------------------------------------------------------------

    def check_gcs(self, bucket: str) -> Optional[Dict]:
        """Check GCS bucket status."""
        url = f"https://storage.googleapis.com/{bucket}"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code == 404:
                return None
            if r.status_code == 200 and "<ListBucketResult" in r.text:
                obj_count = r.text.count("<Key>")
                logger.warning("[GCS] LISTABLE: %s (%d objects)", bucket, obj_count)
                return {"name": bucket, "service": "GCS", "url": url,
                        "status": "LISTABLE", "object_count": obj_count, "severity": "critical"}
            if r.status_code == 403:
                logger.info("[GCS] EXISTS (403): %s", bucket)
                return {"name": bucket, "service": "GCS", "url": url,
                        "status": "EXISTS_NO_ACCESS", "severity": "info"}
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------
    # Azure Blob Storage
    # ------------------------------------------------------------------

    def check_azure(self, account: str) -> Optional[Dict]:
        """Check Azure Blob storage account status."""
        url = f"https://{account}.blob.core.windows.net"
        try:
            r = self.session.get(url, timeout=self.timeout)
            if r.status_code == 404:
                return None
            if r.status_code == 400 and "InvalidQueryParameterValue" in r.text:
                # Account exists but query is malformed (expected)
                logger.info("[Azure] EXISTS: %s", account)
                return {"name": account, "service": "Azure Blob", "url": url,
                        "status": "EXISTS_NO_ACCESS", "severity": "info"}
            if r.status_code == 200:
                logger.warning("[Azure] ACCESSIBLE: %s", account)
                return {"name": account, "service": "Azure Blob", "url": url,
                        "status": "ACCESSIBLE", "severity": "high"}
        except Exception:
            pass
        return None

    # ------------------------------------------------------------------
    # ASN Mapping
    # ------------------------------------------------------------------

    def get_asn_info(self, domain: str) -> Dict:
        """Lookup ASN and CIDR info for the domain's IPs via ipwhois."""
        logger.info("[ASN] Looking up ASN for %s", domain)
        try:
            import socket
            ip = socket.gethostbyname(domain)
            url = f"https://ipwho.is/{ip}"
            r = self.session.get(url, timeout=10)
            if r.status_code == 200:
                data = r.json()
                return {
                    "ip": ip,
                    "asn": data.get("connection", {}).get("asn"),
                    "org": data.get("connection", {}).get("org"),
                    "isp": data.get("connection", {}).get("isp"),
                    "country": data.get("country"),
                    "region": data.get("region"),
                }
        except Exception as e:
            logger.debug("[ASN] Error: %s", e)
        return {}

    # ------------------------------------------------------------------
    # Main pipeline
    # ------------------------------------------------------------------

    def run(self, org: str, domain: Optional[str] = None, asn_map: bool = False) -> Dict:
        logger.info("=" * 60)
        logger.info("Cloud Asset Enumeration — Org: %s", org)
        logger.info("=" * 60)

        candidates = _name_variants(org, domain)
        logger.info("[Cloud] Generated %d name candidates", len(candidates))

        findings: List[Dict] = []

        def check_all(name):
            results = []
            r = self.check_s3(name)
            if r:
                results.append(r)
            r = self.check_gcs(name)
            if r:
                results.append(r)
            r = self.check_azure(name)
            if r:
                results.append(r)
            return results

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(check_all, c): c for c in candidates}
            for future in as_completed(futures):
                for result in future.result():
                    findings.append(result)

        # Severity sort: critical > high > info
        sev_order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
        findings.sort(key=lambda x: sev_order.get(x.get("severity", "info"), 3))

        output: Dict = {
            "org": org,
            "domain": domain,
            "version": "4.0.0",
            "candidates_tested": len(candidates),
            "total_findings": len(findings),
            "findings": findings,
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        if asn_map and domain:
            output["asn_info"] = self.get_asn_info(domain)

        # Stats
        listable = [f for f in findings if f.get("status") == "LISTABLE"]
        exists = [f for f in findings if f.get("status") == "EXISTS_NO_ACCESS"]

        logger.info("=" * 60)
        logger.info("LISTABLE: %d | EXISTS (no access): %d | Total: %d",
                    len(listable), len(exists), len(findings))
        logger.info("=" * 60)

        output["summary"] = {
            "listable_count": len(listable),
            "exists_count": len(exists),
        }

        return output


def main():
    parser = argparse.ArgumentParser(
        description="Cloud Asset Enumeration Tool v4.0 — S3, GCS, Azure Blob",
        epilog="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill",
    )
    parser.add_argument("--org", required=True, help="Organization name (used for permutations)")
    parser.add_argument("--domain", "-d", help="Target domain (adds more name variants)")
    parser.add_argument("--output", "-o", help="Output JSON file")
    parser.add_argument("--threads", "-t", type=int, default=30, help="Thread count (default: 30)")
    parser.add_argument("--timeout", type=int, default=8, help="Request timeout (default: 8)")
    parser.add_argument("--asn-map", action="store_true", help="Map domain IP to ASN/CIDR info")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    enumerator = CloudEnumerator(threads=args.threads, timeout=args.timeout)
    results = enumerator.run(org=args.org, domain=args.domain, asn_map=args.asn_map)

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        logger.info("Results saved to %s", args.output)
    else:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
