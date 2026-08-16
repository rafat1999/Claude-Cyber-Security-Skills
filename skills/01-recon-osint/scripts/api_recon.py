#!/usr/bin/env python3
"""
API Reconnaissance Tool — v4.0
Discovers REST and GraphQL API endpoints, checks for introspection,
and finds exposed API documentation (Swagger/OpenAPI).

Repository: https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill
"""

import argparse
import json
import logging
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlparse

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

# Paths to probe for API endpoints and documentation
API_PATHS = [
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/v3",
    "/v1",
    "/v2",
    "/v3",
    "/rest",
    "/rest/v1",
    "/rest/v2",
    "/service",
    "/services",
    "/ws",
    "/json",
    "/data",
    "/internal/api",
]

GRAPHQL_PATHS = [
    "/graphql",
    "/gql",
    "/graph",
    "/api/graphql",
    "/v1/graphql",
    "/query",
]

SWAGGER_PATHS = [
    "/swagger.json",
    "/swagger.yaml",
    "/openapi.json",
    "/openapi.yaml",
    "/api-docs",
    "/api-docs.json",
    "/api/swagger.json",
    "/api/v1/swagger.json",
    "/api/v2/swagger.json",
    "/swagger-ui.html",
    "/swagger-ui",
    "/redoc",
    "/docs",
    "/api/docs",
    "/v1/docs",
    "/.well-known/openapi",
]

GRAPHQL_INTROSPECTION_QUERY = """
{
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      description
      fields {
        name
        description
        type { name kind }
      }
    }
  }
}
"""

GRAPHQL_SIMPLE_PROBE = '{"query":"{ __typename }"}'


class APIRecon:
    """API & GraphQL reconnaissance engine."""

    def __init__(self, timeout: int = 10, threads: int = 20):
        self.timeout = timeout
        self.threads = threads
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (compatible; SecurityRecon/4.0)",
            "Content-Type": "application/json",
            "Accept": "application/json, text/html, */*",
        })
        self.session.verify = False

    def _get(self, url: str) -> Optional[requests.Response]:
        try:
            r = self.session.get(url, timeout=self.timeout, allow_redirects=True)
            return r
        except Exception:
            return None

    def _post(self, url: str, data: str) -> Optional[requests.Response]:
        try:
            r = self.session.post(url, data=data, timeout=self.timeout)
            return r
        except Exception:
            return None

    def probe_api_paths(self, base_url: str) -> List[Dict[str, Any]]:
        """Probe common API paths and record live endpoints."""
        logger.info("[API] Probing %d paths on %s", len(API_PATHS), base_url)
        results = []

        def check(path):
            url = urljoin(base_url, path)
            r = self._get(url)
            if r is None:
                return None
            is_json = "application/json" in r.headers.get("Content-Type", "")
            auth_header = r.headers.get("WWW-Authenticate", "")
            return {
                "path": path,
                "url": url,
                "status": r.status_code,
                "content_type": r.headers.get("Content-Type", ""),
                "is_json": is_json,
                "auth_scheme": auth_header if auth_header else self._infer_auth(r),
                "size": len(r.content),
            }

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(check, p): p for p in API_PATHS}
            for future in as_completed(futures):
                result = future.result()
                if result and result["status"] not in (404, 410):
                    results.append(result)
                    logger.info("[API] %s → %d (%s)", result["path"], result["status"],
                                "JSON" if result["is_json"] else "non-JSON")

        results.sort(key=lambda x: x["status"])
        return results

    def _infer_auth(self, response: requests.Response) -> str:
        """Infer authentication type from response characteristics."""
        if response.status_code == 401:
            auth = response.headers.get("WWW-Authenticate", "")
            if "Bearer" in auth:
                return "Bearer (JWT)"
            if "Basic" in auth:
                return "HTTP Basic"
            return "Unknown Auth (401)"
        if response.status_code == 403:
            return "Forbidden (possible auth)"
        return ""

    def probe_graphql(self, base_url: str, introspect: bool = True) -> Dict[str, Any]:
        """Detect and optionally introspect GraphQL endpoints."""
        logger.info("[GraphQL] Probing %d paths on %s", len(GRAPHQL_PATHS), base_url)
        result: Dict[str, Any] = {"endpoints": [], "schema": None}

        for path in GRAPHQL_PATHS:
            url = urljoin(base_url, path)
            # Quick type probe
            r = self._post(url, GRAPHQL_SIMPLE_PROBE)
            if r is None:
                continue

            is_gql = (
                r.status_code in (200, 400)
                and ("__typename" in r.text or "errors" in r.text or "data" in r.text)
            )

            if is_gql:
                endpoint_info: Dict[str, Any] = {
                    "url": url,
                    "status": r.status_code,
                    "introspection_enabled": False,
                    "schema_summary": None,
                }
                logger.info("[GraphQL] Endpoint found: %s", url)

                if introspect:
                    schema = self._run_introspection(url)
                    if schema:
                        endpoint_info["introspection_enabled"] = True
                        endpoint_info["schema_summary"] = self._summarize_schema(schema)
                        logger.warning("[GraphQL] Introspection ENABLED on %s", url)

                result["endpoints"].append(endpoint_info)

        return result

    def _run_introspection(self, url: str) -> Optional[Dict]:
        """Run full GraphQL introspection query."""
        payload = json.dumps({"query": GRAPHQL_INTROSPECTION_QUERY})
        r = self._post(url, payload)
        if r and r.status_code == 200:
            try:
                data = r.json()
                if "data" in data and "__schema" in data.get("data", {}):
                    return data["data"]["__schema"]
            except Exception:
                pass
        return None

    def _summarize_schema(self, schema: Dict) -> Dict:
        """Extract a concise summary from a full introspection schema."""
        if not schema:
            return {}

        # Filter out built-in GraphQL types
        user_types = [
            t for t in schema.get("types", [])
            if t["name"] and not t["name"].startswith("__")
        ]

        queries = []
        mutations = []
        subscriptions = []

        query_type = schema.get("queryType", {}).get("name")
        mutation_type = (schema.get("mutationType") or {}).get("name")
        subscription_type = (schema.get("subscriptionType") or {}).get("name")

        for t in user_types:
            if t["name"] == query_type:
                queries = [f["name"] for f in (t.get("fields") or [])]
            elif t["name"] == mutation_type:
                mutations = [f["name"] for f in (t.get("fields") or [])]
            elif t["name"] == subscription_type:
                subscriptions = [f["name"] for f in (t.get("fields") or [])]

        # Flag sensitive-sounding mutations
        sensitive_keywords = ["admin", "delete", "update", "create", "permission", "role", "user", "password", "token", "config"]
        sensitive_mutations = [m for m in mutations if any(k in m.lower() for k in sensitive_keywords)]

        return {
            "query_count": len(queries),
            "mutation_count": len(mutations),
            "subscription_count": len(subscriptions),
            "queries": queries[:20],
            "mutations": mutations[:20],
            "sensitive_mutations": sensitive_mutations,
            "type_count": len(user_types),
            "types": [t["name"] for t in user_types[:30]],
        }

    def probe_swagger(self, base_url: str) -> List[Dict[str, Any]]:
        """Probe for exposed Swagger/OpenAPI documentation."""
        logger.info("[Swagger] Probing %d paths on %s", len(SWAGGER_PATHS), base_url)
        findings = []

        def check(path):
            url = urljoin(base_url, path)
            r = self._get(url)
            if r is None or r.status_code == 404:
                return None
            if r.status_code == 200 and len(r.content) > 100:
                is_spec = (
                    "swagger" in r.text.lower()
                    or "openapi" in r.text.lower()
                    or "paths" in r.text.lower()
                )
                endpoint_count = None
                if is_spec:
                    try:
                        spec = r.json()
                        endpoint_count = len(spec.get("paths", {}))
                    except Exception:
                        pass

                return {
                    "path": path,
                    "url": url,
                    "status": r.status_code,
                    "is_api_spec": is_spec,
                    "endpoint_count": endpoint_count,
                    "content_type": r.headers.get("Content-Type", ""),
                    "size": len(r.content),
                }
            return None

        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(check, p): p for p in SWAGGER_PATHS}
            for future in as_completed(futures):
                result = future.result()
                if result:
                    findings.append(result)
                    if result["is_api_spec"]:
                        logger.warning("[Swagger] API spec exposed: %s (%s endpoints)",
                                       result["url"], result.get("endpoint_count", "?"))
                    else:
                        logger.info("[Swagger] Possible docs page: %s", result["url"])

        return findings

    def run(self, domain: str, graphql_only: bool = False, url: Optional[str] = None) -> Dict[str, Any]:
        """Full API reconnaissance pipeline."""
        base_url = url or f"https://{domain}"
        logger.info("=" * 60)
        logger.info("API Reconnaissance: %s", base_url)
        logger.info("=" * 60)

        results: Dict[str, Any] = {
            "target": base_url,
            "version": "4.0.0",
            "api_endpoints": [],
            "graphql": {},
            "swagger": [],
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }

        if not graphql_only:
            results["api_endpoints"] = self.probe_api_paths(base_url)
            results["swagger"] = self.probe_swagger(base_url)

        results["graphql"] = self.probe_graphql(base_url)

        # Summary
        results["summary"] = {
            "live_api_paths": len([e for e in results["api_endpoints"] if e["status"] == 200]),
            "graphql_endpoints": len(results["graphql"].get("endpoints", [])),
            "graphql_introspection_enabled": any(
                e.get("introspection_enabled") for e in results["graphql"].get("endpoints", [])
            ),
            "swagger_exposed": len([s for s in results["swagger"] if s.get("is_api_spec")]),
        }

        logger.info("=" * 60)
        logger.info("Live API paths: %d | GraphQL: %d | Swagger: %d",
                    results["summary"]["live_api_paths"],
                    results["summary"]["graphql_endpoints"],
                    results["summary"]["swagger_exposed"])
        logger.info("=" * 60)

        return results


def main():
    parser = argparse.ArgumentParser(
        description="API Reconnaissance Tool v4.0",
        epilog="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill",
    )
    parser.add_argument("--domain", "-d", help="Target domain (builds https://domain)")
    parser.add_argument("--url", "-u", help="Explicit base URL (overrides --domain)")
    parser.add_argument("--output", "-o", help="Output JSON file")
    parser.add_argument("--graphql-only", action="store_true", help="Only probe GraphQL endpoints")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout (default: 10)")
    parser.add_argument("--threads", "-t", type=int, default=20, help="Threads (default: 20)")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    if not args.domain and not args.url:
        parser.error("Either --domain or --url is required")

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    recon = APIRecon(timeout=args.timeout, threads=args.threads)
    results = recon.run(
        domain=args.domain or "",
        graphql_only=args.graphql_only,
        url=args.url,
    )

    if args.output:
        with open(args.output, "w") as f:
            json.dump(results, f, indent=2)
        logger.info("Results saved to %s", args.output)
    else:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
