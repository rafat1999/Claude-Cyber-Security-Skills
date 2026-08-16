# Recon & OSINT — Example Usage (v4.0)

> **Authorization Required**: Always confirm written authorization before targeting any system.

---

## 1. Subdomain Enumeration

### Passive Only (Safest — CT Logs + DNS Records)
```bash
python scripts/subdomain_enum.py -d example.com --passive-only -o subs_passive.json
```

### Active with Brute-Force + Permutations
```bash
python scripts/subdomain_enum.py -d example.com \
  -w resources/common_subdomains.txt \
  --permutations \
  --threads 30 \
  -o subs_full.json
```

### Custom DNS Server
```bash
python scripts/subdomain_enum.py -d example.com -n 8.8.8.8 --passive-only -o subs.json
```

---

## 2. DNS Reconnaissance

### Full DNS Recon
```bash
python scripts/dns_recon.py -d example.com -o dns_report.json
```

### Zone Transfer Check Only
```bash
python scripts/dns_recon.py -d example.com --check-zone-transfer -v
```

---

## 3. Technology Fingerprinting

### Single Target (with Favicon Hash for Shodan Pivoting)
```bash
python scripts/tech_fingerprint.py -u https://example.com --favicon-hash -o tech.json
```

### Multiple Targets
```bash
echo -e "https://site1.com\nhttps://site2.com" > targets.txt
python scripts/tech_fingerprint.py -U targets.txt -o tech_report.json
```

---

## 4. Subdomain Takeover Scan (NEW in v4)

### From subdomain_enum.py JSON output
```bash
python scripts/takeover_scan.py --input subs_full.json -o takeover_report.json
```

### From a plain text list
```bash
python scripts/takeover_scan.py --domains-file subs.txt -o takeover_report.json
```

---

## 5. Cloud Asset Discovery (NEW in v4)

### Basic enumeration
```bash
python scripts/cloud_enum.py --org "Acme Corp" --domain acme.com -o cloud_assets.json
```

### With ASN mapping
```bash
python scripts/cloud_enum.py --org "Acme Corp" --domain acme.com --asn-map -o cloud_assets.json
```

---

## 6. API & GraphQL Reconnaissance (NEW in v4)

### Full API recon (REST + GraphQL + Swagger)
```bash
python scripts/api_recon.py -d example.com -o api_report.json
```

### GraphQL only
```bash
python scripts/api_recon.py -u https://example.com/graphql --graphql-only -o gql.json
```

---

## 7. Full Pipeline (Recommended Workflow)

```bash
#!/bin/bash
TARGET="example.com"
ORG="Example Corp"

echo "[1/7] Passive subdomain discovery..."
python scripts/subdomain_enum.py -d $TARGET --passive-only -o subs_passive.json

echo "[2/7] DNS recon..."
python scripts/dns_recon.py -d $TARGET -o dns.json

echo "[3/7] Active subdomain enumeration + permutations..."
python scripts/subdomain_enum.py -d $TARGET \
  -w resources/common_subdomains.txt \
  --permutations --threads 30 -o subs_full.json

echo "[4/7] Subdomain takeover scan..."
python scripts/takeover_scan.py --input subs_full.json -o takeover.json

echo "[5/7] Cloud asset discovery..."
python scripts/cloud_enum.py --org "$ORG" -d $TARGET --asn-map -o cloud.json

echo "[6/7] Tech fingerprinting on live assets..."
# Assumes you've extracted live URLs from subs_full.json into live_urls.txt
python scripts/tech_fingerprint.py -U live_urls.txt --favicon-hash -o tech.json

echo "[7/7] API recon..."
python scripts/api_recon.py -d $TARGET -o api.json

echo "Done. Review: takeover.json, cloud.json, api.json for critical findings."
```
