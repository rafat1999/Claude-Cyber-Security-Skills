---
name: Reconnaissance & OSINT Automation
description: Passive and active reconnaissance, subdomain enumeration, DNS analysis, technology fingerprinting, subdomain takeover detection, cloud asset discovery, API recon, and OSINT correlation for authorized security assessments
version: 4.0.0
author: S.H.Rafat
tags: [cybersecurity, reconnaissance, osint, enumeration, dns, subdomain, fingerprinting, cloud, api-recon, takeover]
---

# Reconnaissance & OSINT Automation — v4.0

## Purpose

Enable Claude to conduct comprehensive reconnaissance and open-source intelligence gathering during authorized security assessments. Claude performs passive and active recon using its native analysis capabilities and orchestrates the included scripts for deep, automated coverage.

> **Authorization Required**: Always confirm written authorization for the target scope before proceeding. Unauthorized reconnaissance is illegal in most jurisdictions.

---

## Activation Triggers

This skill activates when the user asks about:
- Subdomain enumeration, discovery, or takeover
- DNS reconnaissance, zone transfers, or DNS record analysis
- OSINT gathering on a domain, organization, or person
- Technology fingerprinting or stack identification
- Port scanning, service detection, or banner grabbing
- Google dorking or advanced search query generation
- WHOIS, certificate transparency, or Shodan/Censys queries
- Cloud asset discovery (S3, GCS, Azure Blob)
- API reconnaissance, GraphQL introspection
- Subdomain takeover or dangling CNAME detection
- Breach/credential intel correlation
- JA4+/JARM/favicon hash pivoting
- Attack surface mapping or perimeter discovery

---

## Prerequisites

```bash
pip install requests dnspython python-whois beautifulsoup4 shodan tldextract ipwhois
```

**Optional enhanced capabilities:**
- `nmap` — Active port scanning
- `amass` — Advanced subdomain enumeration
- `theHarvester` — Email and domain harvesting
- `subfinder` — Fast passive subdomain enumeration
- `httpx` — Fast HTTP probing
- Shodan API key — Internet-wide device search (`SHODAN_API_KEY` env var)
- Censys API key — Certificate and host search (`CENSYS_API_KEY` env var)
- HaveIBeenPwned API key — Breach intel (`HIBP_API_KEY` env var)

---

## Core Capabilities

### 1. Passive Reconnaissance (No Direct Target Contact)

**When the user asks for passive recon or OSINT:**

1. **WHOIS Analysis** — Query domain registration records for registrant, registrar, nameservers, and dates. Flag privacy-protected registrations and registrar patterns. Cross-reference registration dates against certificate issuance dates.
2. **Certificate Transparency Logs** — Search crt.sh for all certificates issued to the domain and subdomains. Extract SANs (Subject Alternative Names) to discover hidden subdomains. Look for wildcard certs that imply broad subdomain usage.
3. **DNS Records (Passive)** — Enumerate A, AAAA, MX, NS, TXT, SOA, SRV, and CNAME records using public resolvers. Analyze SPF, DKIM, and DMARC for email security posture.
4. **Search Engine Dorking** — Generate targeted dork queries to discover exposed files, login portals, and configuration leaks:
   - `site:target.com filetype:pdf` — Exposed documents
   - `site:target.com inurl:admin` — Admin panels
   - `site:target.com ext:env OR ext:config` — Config files
   - `"@target.com" site:linkedin.com` — Employee enumeration
   - `"target.com" site:pastebin.com` — Credential leaks
   - `site:target.com ext:log OR ext:bak` — Log and backup files
   - `site:target.com inurl:swagger OR inurl:api-docs` — Exposed API docs
5. **Shodan/Censys Queries** — Search for internet-exposed services, open ports, banners, and vulnerabilities associated with the target's IP ranges.
6. **Git/Code Repository Search** — Search GitHub/GitLab for leaked credentials, API keys, and internal information:
   - `org:targetorg api_key`
   - `filename:.env target.com`
   - `"target.com" password`
   - `filename:*.map "target.com"` — Source map leaks
   - Search npm/PyPI packages for internal references and secrets

### 2. Subdomain Enumeration

**When the user asks to enumerate subdomains:**

1. **Certificate Transparency** — Extract all SANs from crt.sh/Censys certificates (most effective passive method)
2. **DNS Brute-Force** — Run subdomain_enum.py against the expanded wordlist in `resources/`
3. **Wildcard Detection** — Query random subdomains to detect wildcard DNS responses and filter false positives
4. **Resolution Validation** — Resolve all candidates to IP addresses; discard NXDOMAINs
5. **HTTP Probing** — Check which subdomains respond on ports 80/443; identify web applications
6. **Infrastructure Grouping** — Group discovered subdomains by IP/ASN to map cloud vs. on-prem assets
7. **Subdomain Takeover Scan** — For every subdomain with a dangling CNAME, check the `can-i-take-over-xyz` fingerprint database and flag candidates

**Output format for subdomain findings:**
```
Target: example.com
Discovery Method: CT Logs + DNS Brute-Force + Permutation
Discovered: 47 subdomains | Live: 39 | Takeover Candidates: 2

LIVE SUBDOMAINS:
  admin.example.com       → 203.0.113.10  [HTTP 200] [nginx/1.18]
  dev.example.com         → 203.0.113.11  [HTTP 302 → /login]
  api.example.com         → 203.0.113.12  [HTTP 200] [cloudflare]
  internal.example.com    → 10.0.0.5      [No public response — internal?]

⚠ TAKEOVER CANDIDATES:
  assets.example.com      → CNAME: assets.s3-website-us-east-1.amazonaws.com [UNCLAIMED S3]
  blog.example.com        → CNAME: example.github.io [UNCLAIMED GitHub Pages]

INFRASTRUCTURE CLUSTERS:
  203.0.113.10-15 → AS12345 (Company Hosting)
  Cloudflare CDN → 7 subdomains proxied
```

### 3. Subdomain Takeover Detection *(New in v4)*

**When the user asks to check for subdomain takeovers:**

1. For every discovered subdomain, resolve its CNAME chain completely
2. Check if the final CNAME target is unclaimed using known service fingerprints:
   - **S3**: `NoSuchBucket` in response body
   - **GitHub Pages**: `There isn't a GitHub Pages site here`
   - **Heroku**: `No such app`
   - **Fastly**: `Fastly error: unknown domain`
   - **Azure**: `404 Web Site not found`
   - **Shopify**: `Sorry, this shop is currently unavailable`
3. Cross-reference against the `can-i-take-over-xyz` fingerprint list
4. Rate severity: **Critical** if the service allows registration without domain verification (S3, GitHub Pages), **High** otherwise

Run with:
```bash
python scripts/takeover_scan.py --input subdomains.json --output takeover_report.json
```

### 4. Cloud Asset Discovery *(New in v4)*

**When the user asks to enumerate cloud storage or map cloud infrastructure:**

1. **S3 Bucket Permutation** — Generate bucket name candidates from org name variations:
   - `orgname`, `orgname-backup`, `orgname-dev`, `orgname-prod`, `orgname-assets`
   - `orgname.com`, `www.orgname.com`, `cdn.orgname`
   - Check for listable (`ListBucket`) and readable (`GetObject`) permissions
2. **GCS Bucket Discovery** — Same permutations against `storage.googleapis.com`
3. **Azure Blob** — Probe `orgname.blob.core.windows.net` variations
4. **ASN → CIDR Mapping** — Resolve target org's ASN from WHOIS/BGP data, expand to all CIDR ranges, and attribute subnets to cloud providers using published IP ranges (AWS, GCP, Azure, Cloudflare)

```bash
python scripts/cloud_enum.py --org "Target Corp" --domain target.com --output cloud_assets.json
```

**Cloud findings format:**
```
CLOUD ASSETS — Target Corp
S3 Buckets:
  ✗ target-backup         → 403 Forbidden (exists, access denied)
  ✓ target-dev-assets     → 200 LISTABLE — 142 objects exposed!
  ✗ target-prod           → 404 Not Found

Azure Blobs:
  ✗ targetcorp.blob.core.windows.net → 404

GCS Buckets:
  ✗ target-media          → 403 Forbidden (exists)

ASN Attribution:
  AS12345 (Target Corp) → 203.0.113.0/24 → On-premise DC
  203.0.114.0/26 → AWS us-east-1 (matches EC2 IP ranges)
```

### 5. Active Port Scanning & Service Detection

**When the user asks to scan ports or detect services:**

1. Define scan scope (host, subnet, CIDR range) and confirm authorization
2. Select scan technique: SYN scan (requires root), connect scan (no root), or stealth options
3. Run top-1000 ports first, then targeted service ports
4. Perform service version detection (`-sV`) on all open ports
5. Run OS fingerprinting (`-O`) if authorized
6. Grab banners from discovered services
7. Flag services with known vulnerabilities based on version data

**Provide Nmap commands ready to run:**
```bash
# Quick discovery
nmap -sn 203.0.113.0/24

# Top 1000 TCP ports with service detection
nmap -sV -sC --top-ports 1000 -oA scan_results 203.0.113.10

# Full port scan with script engine
nmap -sV -sC -p- -T4 -oA full_scan 203.0.113.10

# UDP scan on common ports
nmap -sU --top-ports 100 -oA udp_scan 203.0.113.10
```

### 6. DNS Reconnaissance

**When the user asks for DNS analysis:**

1. Enumerate all record types: A, AAAA, MX, NS, TXT, SOA, SRV, CNAME, PTR, CAA
2. **Zone Transfer Attempt** (AXFR) — Try against all discovered nameservers
3. **Email Security Analysis:**
   - SPF: Check for `~all` (softfail) or `?all` (neutral) — both are weak
   - DMARC: Missing DMARC = zero enforcement; `p=none` = monitoring only
   - DKIM: Check selector existence and key strength
4. **Reverse DNS** — PTR lookups on all discovered IPs to find additional hostnames
5. **DNS History** — Check SecurityTrails or PassiveDNS for historical DNS records
6. **CAA Records** — Identify which CAs are authorized to issue certificates

**Flag these misconfigurations:**
- Zone transfer allowed → Exposes full DNS zone
- No DMARC record → Email spoofing possible
- SPF `+all` → Any server can send as this domain
- DNSSEC not configured → DNS cache poisoning risk
- No CAA record → Any CA can issue certificates

### 7. Technology Fingerprinting

**When the user asks to fingerprint technology:**

1. Analyze HTTP response headers
2. Examine HTML source for meta tags, script includes, CSS frameworks
3. Check `/robots.txt`, `/sitemap.xml`, `/.well-known/` for framework leaks
4. Test common CMS paths (`/wp-admin/`, `/administrator/`, `/wp-json/`)
5. Analyze JavaScript files for version strings and source maps
6. Detect WAF presence through header analysis and response behavior
7. Identify CDN (Cloudflare, Akamai, Fastly, CloudFront) via IP ranges and headers
8. **Favicon hash pivot** — Compute `mmh3` hash of `/favicon.ico` and search Shodan for `http.favicon.hash:<hash>` to find sibling infrastructure hidden behind CDNs
9. **JARM/JA4+ fingerprinting** — TLS fingerprint the target; use hash to discover related infrastructure on Shodan/Censys

**Technology stack report format:**
```
URL: https://example.com

WEB SERVER:    nginx/1.18.0 (Ubuntu)
APPLICATION:   WordPress 6.4.2
LANGUAGE:      PHP 8.1
DATABASE:      MySQL (inferred from wp-config patterns)
CDN/WAF:       Cloudflare
JS LIBRARIES:  jQuery 3.6.0, Bootstrap 5.3
TLS:           TLS 1.3, ECDHE-RSA-AES256-GCM-SHA384
FAVICON HASH:  mmh3:-123456789 → 3 sibling hosts on Shodan

NOTABLE HEADERS:
  ✗ Missing: X-Content-Type-Options
  ✗ Missing: X-Frame-Options
  ✗ Missing: Content-Security-Policy
  ✓ Present: Strict-Transport-Security
```

### 8. API Reconnaissance *(New in v4)*

**When the user asks to recon APIs or find GraphQL endpoints:**

1. **Common API path probing** — Check `/api`, `/api/v1`, `/api/v2`, `/v1`, `/v2`, `/rest`, `/graphql`, `/gql`
2. **Swagger/OpenAPI discovery** — Probe `/swagger.json`, `/openapi.json`, `/api-docs`, `/swagger-ui.html`, `/redoc`
3. **GraphQL introspection** — Send `{ __schema { types { name } } }` to detect and enumerate schema
4. **API authentication discovery** — Identify auth schemes from `WWW-Authenticate` headers and 401/403 response patterns
5. **Postman/Swagger leaks** — Search GitHub for exported Postman collections referencing the target

```bash
python scripts/api_recon.py --domain target.com --output api_report.json
```

**API findings format:**
```
API RECONNAISSANCE — target.com

DISCOVERED ENDPOINTS:
  ✓ /api/v2         → 200 OK [JSON] [Bearer Auth]
  ✓ /graphql        → 200 OK [GraphQL — INTROSPECTION ENABLED!]
  ✓ /swagger-ui.html → 200 OK [Swagger UI exposed]
  ✗ /api/v1         → 301 → /api/v2

GRAPHQL SCHEMA (via introspection):
  Types: User, Product, Order, AdminPanel
  Mutations: createUser, deleteUser, updatePermissions ← HIGH RISK

SWAGGER EXPOSED — 47 endpoints documented publicly
  Sensitive endpoints: /admin/users, /internal/config
```

### 9. Breach & Credential Intel *(New in v4)*

**When the user asks to correlate breach data or check email exposure:**

1. Identify likely email format from discovered employee data (LinkedIn/OSINT)
2. Query HaveIBeenPwned API for breaches affecting the domain
3. Search public combolists passively (no downloading) via DeHashed/IntelligenceX APIs
4. Correlate discovered email accounts with breach records
5. Flag accounts with confirmed credential exposure as priority targets for password spraying (with authorization)

```bash
python scripts/breach_intel.py --domain target.com --api-key $HIBP_API_KEY --output breach_report.json
```

### 10. OSINT Correlation & Reporting

**When the user asks to correlate OSINT findings:**

1. Cross-reference IP ranges across WHOIS, ASN lookups, and cloud provider IP lists
2. Map employee data (LinkedIn/email patterns) to organizational structure
3. Correlate exposed credentials from paste sites against discovered email formats
4. Identify third-party services and SaaS platforms in use (via DNS records, JS imports)
5. Build infrastructure map showing relationships between assets
6. **Attack path analysis** — Identify the shortest path from external to sensitive internal assets based on recon data

---

## Output Standards

Every recon engagement should produce a structured report:

```markdown
# Reconnaissance Report — [Target]
Date: [Date] | Scope: [Authorized Scope] | Analyst: [Name]

## Executive Summary
[2-3 sentence overview of key findings]

## Discovered Assets
- Subdomains: N found, N live, N takeover candidates
- IP Ranges: [CIDRs]
- Cloud Assets: [S3/GCS/Azure findings]
- Open Services: [Top findings]
- Technologies: [Stack summary]
- APIs: [Exposed endpoints]

## Key Findings (by Severity)
### Critical
1. [Subdomain takeover / listable S3 bucket / GraphQL introspection]

### High
2. [Missing DMARC / exposed admin panel / API docs public]

### Medium
3. [Outdated software versions / weak SPF / missing security headers]

## Attack Surface Summary
[Map of entry points for follow-on testing]

## Recommended Next Steps
- Feed live web apps → Skill 09 (Web Security)
- Feed discovered services → Skill 02 (Vulnerability Scanner)
- Feed cloud assets → Skill 10 (Cloud Security)
- Feed takeover candidates → immediate remediation
- Feed GraphQL schema → Skill 09 (API Security)
```

---

## Script Reference

### `subdomain_enum.py` — Subdomain Discovery

```bash
# Passive only (CT logs + DNS records)
python scripts/subdomain_enum.py --domain target.com --passive-only --output results.json

# Full enumeration with brute-force + permutations
python scripts/subdomain_enum.py --domain target.com \
  --wordlist resources/common_subdomains.txt \
  --permutations \
  --threads 30 \
  --output results.json
```

### `dns_recon.py` — DNS Reconnaissance

```bash
# Full DNS recon
python scripts/dns_recon.py --domain target.com --output dns_report.json

# Zone transfer check only
python scripts/dns_recon.py --domain target.com --check-zone-transfer --verbose
```

### `tech_fingerprint.py` — Technology Fingerprinting

```bash
# Single URL with favicon hash
python scripts/tech_fingerprint.py --url https://target.com --favicon-hash --output tech.json

# Batch fingerprinting
python scripts/tech_fingerprint.py --urls urls.txt --output tech_report.json
```

### `takeover_scan.py` *(New)* — Subdomain Takeover Detection

```bash
# Scan subdomain list from JSON
python scripts/takeover_scan.py --input subdomains.json --output takeover_report.json

# Scan a flat text list of subdomains
python scripts/takeover_scan.py --domains-file subs.txt --output takeover_report.json
```

### `cloud_enum.py` *(New)* — Cloud Asset Discovery

```bash
# Enumerate cloud storage by org name
python scripts/cloud_enum.py --org "Target Corp" --domain target.com --output cloud.json

# Include ASN mapping
python scripts/cloud_enum.py --org "Target Corp" --domain target.com --asn-map --output cloud.json
```

### `api_recon.py` *(New)* — API & GraphQL Reconnaissance

```bash
# Full API recon against a domain
python scripts/api_recon.py --domain target.com --output api_report.json

# GraphQL introspection only
python scripts/api_recon.py --url https://target.com/graphql --graphql-only --output gql.json
```

### `breach_intel.py` *(New)* — Breach & Credential Intel

```bash
# Domain-level breach check
python scripts/breach_intel.py --domain target.com --api-key $HIBP_API_KEY --output breach.json
```

---

## Integration Workflow (Full Pipeline)

```bash
TARGET="target.com"
ORG="Target Corp"

# Step 1: Passive subdomain discovery
python scripts/subdomain_enum.py -d $TARGET --passive-only -o subs_passive.json

# Step 2: Full DNS recon
python scripts/dns_recon.py -d $TARGET -o dns.json

# Step 3: Active enumeration + permutations
python scripts/subdomain_enum.py -d $TARGET \
  -w resources/common_subdomains.txt \
  --permutations -t 30 -o subs_active.json

# Step 4: Takeover scan on all discovered subs
python scripts/takeover_scan.py --input subs_active.json -o takeover.json

# Step 5: Cloud asset discovery
python scripts/cloud_enum.py --org "$ORG" -d $TARGET -o cloud.json

# Step 6: Tech fingerprinting on live web assets
python scripts/tech_fingerprint.py -U live_urls.txt --favicon-hash -o tech.json

# Step 7: API recon
python scripts/api_recon.py -d $TARGET -o api.json

# Step 8: Breach intel
python scripts/breach_intel.py -d $TARGET --api-key $HIBP_API_KEY -o breach.json
```

---

## Skill Integration

| Next Step | Condition | Target Skill |
|-----------|-----------|--------------|
| Vulnerability assessment | Live services discovered | → Skill 02 |
| Web application testing | Web apps found | → Skill 09 |
| API security testing | GraphQL/REST APIs found | → Skill 09 |
| Cloud asset auditing | Cloud storage found | → Skill 10 |
| Network traffic analysis | PCAP capture available | → Skill 08 |
| IOC correlation | Suspicious infrastructure found | → Skill 06 |
| Takeover remediation | Dangling CNAMEs found | → Immediate action |

---

## Precision Rules

- Always separate **confirmed** assets (resolved + responding) from **candidate** assets (CT-log only)
- Tag every finding with its **discovery source** so results are reproducible
- Mark cloud assets as **listable**, **accessible (403)**, or **not found (404)** — don't call a 403 "safe"
- For subdomain takeovers, only report **Critical** if you can confirm the unclaimed resource; mark others **Unverified**

---

## References

- [OWASP Testing Guide — Information Gathering](https://owasp.org/www-project-web-security-testing-guide/)
- [MITRE ATT&CK — Reconnaissance (TA0043)](https://attack.mitre.org/tactics/TA0043/)
- [Certificate Transparency — crt.sh](https://crt.sh/)
- [Shodan Search Engine](https://www.shodan.io/)
- [DNSDumpster](https://dnsdumpster.com/)
- [Google Hacking Database (GHDB)](https://www.exploit-db.com/google-hacking-database)
- [can-i-take-over-xyz — Subdomain takeover fingerprints](https://github.com/EdOverflow/can-i-take-over-xyz)
- [JA4+ Network Fingerprinting](https://github.com/FoxIO-LLC/ja4)
- [HaveIBeenPwned API](https://haveibeenpwned.com/API/v3)
- [cloud_enum — Cloud Storage Enumeration](https://github.com/initstring/cloud_enum)
