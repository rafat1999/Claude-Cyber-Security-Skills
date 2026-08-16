#!/usr/bin/env python3
"""
Recon & OSINT Report Generator — v4.0
Reads JSON output files from all skill scripts and produces a fully
filled Word (.docx) report matching the recon-osint-report-template layout.

Usage:
    python scripts/generate_report.py \\
        --domain target.com \\
        --org "Target Corp" \\
        --analyst "Your Name" \\
        --scope "*.target.com, 203.0.113.0/24" \\
        --auth-ref "AUTH-2026-001" \\
        --subs      results/subs_full.json \\
        --dns       results/dns.json \\
        --takeover  results/takeover.json \\
        --cloud     results/cloud.json \\
        --api       results/api.json \\
        --tech      results/tech.json \\
        --output    "Target_Corp_Recon_Report.docx"

All --subs / --dns / --takeover / --cloud / --api / --tech flags are
optional. Missing files produce placeholder rows in the report.

Repository: https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill
"""

import argparse
import json
import os
import sys
import time
from datetime import date
from typing import Any, Dict, List, Optional, Tuple

try:
    from docx import Document
    from docx.shared import Pt, RGBColor, Inches, Cm
    from docx.enum.text import WD_ALIGN_PARAGRAPH
    from docx.enum.table import WD_ALIGN_VERTICAL
    from docx.oxml.ns import qn
    from docx.oxml import OxmlElement
    import copy
except ImportError:
    print("[!] python-docx required: pip install python-docx")
    sys.exit(1)


# ── Colour palette (matches the JS generator) ──────────────────────────
C = {
    "dark_blue":   (13,  27,  42),
    "accent_blue": (30, 111, 224),
    "critical":    (192, 57,  43),
    "high":        (230, 126, 34),
    "medium":      (241, 196, 15),
    "info":        (46,  204, 113),
    "light_gray":  (244, 246, 248),
    "mid_gray":    (189, 195, 199),
    "text_dark":   (26,  26,  46),
    "white":       (255, 255, 255),
}

SEV_COLOR = {
    "CRITICAL": C["critical"],
    "HIGH":     C["high"],
    "MEDIUM":   C["medium"],
    "LOW":      C["info"],
    "INFO":     C["info"],
}

SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ── Low-level XML helpers ───────────────────────────────────────────────

def rgb_hex(rgb: Tuple[int,int,int]) -> str:
    return "{:02X}{:02X}{:02X}".format(*rgb)

def set_cell_bg(cell, rgb: Tuple[int,int,int]):
    """Set table cell background colour via XML shading."""
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), rgb_hex(rgb))
    # Remove existing shd if present
    for existing in tcPr.findall(qn("w:shd")):
        tcPr.remove(existing)
    tcPr.append(shd)

def set_cell_borders(cell, color_rgb: Tuple[int,int,int] = C["mid_gray"], sz: int = 4):
    """Apply thin borders to all four sides of a cell."""
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcBorders = OxmlElement("w:tcBorders")
    hex_color = rgb_hex(color_rgb)
    for side in ("top", "left", "bottom", "right"):
        border = OxmlElement(f"w:{side}")
        border.set(qn("w:val"), "single")
        border.set(qn("w:sz"), str(sz))
        border.set(qn("w:space"), "0")
        border.set(qn("w:color"), hex_color)
        tcBorders.append(border)
    for existing in tcPr.findall(qn("w:tcBorders")):
        tcPr.remove(existing)
    tcPr.append(tcBorders)

def set_cell_no_borders(cell):
    """Remove all cell borders (used for cover/header cells)."""
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcBorders = OxmlElement("w:tcBorders")
    for side in ("top", "left", "bottom", "right", "insideH", "insideV"):
        border = OxmlElement(f"w:{side}")
        border.set(qn("w:val"), "none")
        border.set(qn("w:sz"), "0")
        border.set(qn("w:space"), "0")
        border.set(qn("w:color"), "FFFFFF")
        tcBorders.append(border)
    for existing in tcPr.findall(qn("w:tcBorders")):
        tcPr.remove(existing)
    tcPr.append(tcBorders)

def set_cell_margin(cell, top=60, bottom=60, left=108, right=108):
    tc = cell._tc
    tcPr = tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for side, val in [("top", top), ("bottom", bottom), ("left", left), ("right", right)]:
        m = OxmlElement(f"w:{side}")
        m.set(qn("w:w"), str(val))
        m.set(qn("w:type"), "dxa")
        tcMar.append(m)
    for existing in tcPr.findall(qn("w:tcMar")):
        tcPr.remove(existing)
    tcPr.append(tcMar)

def set_col_widths(table, widths_twips: List[int]):
    """Force column widths on every cell (needed for consistent rendering)."""
    tbl = table._tbl
    tblPr = tbl.find(qn("w:tblPr"))
    if tblPr is None:
        tblPr = OxmlElement("w:tblPr")
        tbl.insert(0, tblPr)
    # Set tblW
    tblW = tblPr.find(qn("w:tblW"))
    if tblW is None:
        tblW = OxmlElement("w:tblW")
        tblPr.append(tblW)
    total = sum(widths_twips)
    tblW.set(qn("w:w"), str(total))
    tblW.set(qn("w:type"), "dxa")
    # Set tblGrid
    for existing in tbl.findall(qn("w:tblGrid")):
        tbl.remove(existing)
    grid = OxmlElement("w:tblGrid")
    for w in widths_twips:
        gc = OxmlElement("w:gridCol")
        gc.set(qn("w:w"), str(w))
        grid.append(gc)
    tbl.insert(list(tbl).index(tblPr) + 1, grid)
    # Set each cell width
    for row in table.rows:
        for i, cell in enumerate(row.cells):
            if i < len(widths_twips):
                tc = cell._tc
                tcPr = tc.get_or_add_tcPr()
                tcW = tcPr.find(qn("w:tcW"))
                if tcW is None:
                    tcW = OxmlElement("w:tcW")
                    tcPr.append(tcW)
                tcW.set(qn("w:w"), str(widths_twips[i]))
                tcW.set(qn("w:type"), "dxa")

def para_in_cell(cell, text: str, bold=False, color=C["text_dark"],
                 size=19, align=WD_ALIGN_PARAGRAPH.LEFT, italic=False):
    """Clear a cell and write a single styled paragraph into it."""
    cell.paragraphs[0].clear()
    p = cell.paragraphs[0]
    p.alignment = align
    run = p.add_run(text)
    run.bold = bold
    run.italic = italic
    run.font.size = Pt(size / 2)
    run.font.color.rgb = RGBColor(*color)
    run.font.name = "Calibri"
    return p

def heading_para(doc, text: str, level: int = 1):
    """Add a section heading with blue underline rule."""
    p = doc.add_paragraph()
    p.style = doc.styles["Normal"]
    run = p.add_run(text)
    run.bold = True
    run.font.name = "Calibri"
    if level == 1:
        run.font.size = Pt(14)
        run.font.color.rgb = RGBColor(*C["dark_blue"])
        # Bottom border
        pPr = p._p.get_or_add_pPr()
        pBdr = OxmlElement("w:pBdr")
        bot = OxmlElement("w:bottom")
        bot.set(qn("w:val"), "single")
        bot.set(qn("w:sz"), "8")
        bot.set(qn("w:space"), "1")
        bot.set(qn("w:color"), rgb_hex(C["accent_blue"]))
        pBdr.append(bot)
        pPr.append(pBdr)
    else:
        run.font.size = Pt(12)
        run.font.color.rgb = RGBColor(*C["accent_blue"])
    p.paragraph_format.space_before = Pt(14)
    p.paragraph_format.space_after = Pt(6)
    return p

def add_spacer(doc, size_pt=6):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(size_pt)

def add_page_break(doc):
    doc.add_page_break()


# ── Data loading ────────────────────────────────────────────────────────

def load_json(path: Optional[str]) -> Optional[Dict]:
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path) as f:
            return json.load(f)
    except Exception as e:
        print(f"[!] Could not read {path}: {e}")
        return None


# ── Data extraction helpers ─────────────────────────────────────────────

def extract_subdomains(subs_data: Optional[Dict]) -> List[Dict]:
    """Return list of {subdomain, ip, ports, status, notes} from subdomain_enum output."""
    if not subs_data:
        return []
    resolved = subs_data.get("resolved", {})
    dangling = subs_data.get("dangling_cnames", {})
    all_subs = subs_data.get("subdomains", [])
    rows = []
    for sub in sorted(all_subs):
        if sub in dangling:
            rows.append({"subdomain": sub, "ip": "CNAME →", "ports": "—",
                         "status": "⚠ TAKEOVER", "notes": f"→ {dangling[sub]}"})
        elif sub in resolved:
            ips = resolved[sub]
            rows.append({"subdomain": sub, "ip": ", ".join(ips[:2]),
                         "ports": "80, 443", "status": "LIVE", "notes": ""})
        else:
            rows.append({"subdomain": sub, "ip": "—", "ports": "—",
                         "status": "NXDOMAIN", "notes": "Candidate only (CT log)"})
    return rows

def extract_dns(dns_data: Optional[Dict]) -> Dict:
    """Return email security and zone transfer info."""
    out = {"spf": "Not found", "dmarc": "Not found", "dkim": "Not found",
           "zone_transfer": "Not tested", "dnssec": "Not configured",
           "caa": "Not configured"}
    if not dns_data:
        return out
    email = dns_data.get("email_security", {})
    spf = email.get("spf")
    if spf:
        record = spf.get("record", "")
        all_policy = spf.get("mechanisms", {})
        warn = " ⚠ softfail (~all) — weak enforcement" if "~all" in record else ""
        out["spf"] = record + warn
    dmarc = email.get("dmarc")
    if dmarc:
        out["dmarc"] = dmarc.get("record", "Found")
    else:
        out["dmarc"] = f"MISSING — no _dmarc.{dns_data.get('domain','')} record"
    dkim = email.get("dkim_selector_test")
    if dkim and dkim.get("found"):
        out["dkim"] = f"{dkim['selector']}._domainkey found"
    zt = dns_data.get("zone_transfer", {})
    if zt.get("vulnerable"):
        out["zone_transfer"] = "⚠ VULNERABLE — zone transfer succeeded"
    else:
        ns_results = zt.get("nameservers", {})
        refused = [ns for ns, v in ns_results.items() if v.get("status") == "REFUSED"]
        out["zone_transfer"] = f"REFUSED on all nameservers — {', '.join(refused)}" if refused else "Not tested"
    records = dns_data.get("records", {})
    out["caa"] = "Configured" if records.get("CAA") else "Not configured — any CA can issue certificates"
    return out

def extract_cloud(cloud_data: Optional[Dict]) -> List[Dict]:
    if not cloud_data:
        return []
    return [
        {"name": f.get("name",""), "service": f.get("service",""),
         "status": f.get("status",""), "severity": f.get("severity","info"),
         "object_count": f.get("object_count")}
        for f in cloud_data.get("findings", [])
    ]

def extract_tech(tech_data: Optional[Dict]) -> Dict:
    """Return flat tech stack dict from tech_fingerprint output (single URL or list)."""
    if not tech_data:
        return {}
    if isinstance(tech_data, list):
        tech_data = tech_data[0] if tech_data else {}
    tech = tech_data.get("technologies", {})
    servers = tech.get("server", [])
    cms     = tech.get("cms", [])
    fw      = tech.get("frameworks", [])
    waf     = tech.get("waf", [])
    cdn     = tech.get("cdn", [])
    sec_hdrs = tech_data.get("security_headers", {})
    favicon = tech_data.get("favicon", {})
    return {
        "server":    ", ".join(servers) if servers else "Unknown",
        "cms":       ", ".join(cms) if cms else "Not detected",
        "framework": ", ".join(fw)  if fw  else "Not detected",
        "cdn_waf":   ", ".join(waf + cdn) if (waf or cdn) else "Not detected",
        "tls":       tech_data.get("ssl", {}).get("tls", "Unknown"),
        "favicon_hash": str(favicon.get("mmh3_hash","")) if favicon else "",
        "shodan_query":  favicon.get("shodan_query","") if favicon else "",
        "sec_headers_present": sec_hdrs.get("present", {}),
        "sec_headers_missing": [m.get("header","") for m in sec_hdrs.get("missing", [])],
    }

def extract_api(api_data: Optional[Dict]) -> Dict:
    if not api_data:
        return {"live_api": 0, "graphql": [], "swagger": 0, "introspection": False}
    summary = api_data.get("summary", {})
    gql_endpoints = api_data.get("graphql", {}).get("endpoints", [])
    return {
        "live_api": summary.get("live_api_paths", 0),
        "graphql": gql_endpoints,
        "swagger": summary.get("swagger_exposed", 0),
        "introspection": summary.get("graphql_introspection_enabled", False),
    }

def extract_takeover(takeover_data: Optional[Dict]) -> List[Dict]:
    if not takeover_data:
        return []
    return [f for f in takeover_data.get("findings", []) if f.get("confirmed")]


# ── Finding generation ──────────────────────────────────────────────────

def auto_findings(subs_data, dns_data, cloud_data, api_data, tech_data, takeover_data) -> List[Dict]:
    """
    Build a prioritised finding list from scan data.
    Each finding: {id, severity, title, description, evidence, impact, remediation}
    """
    findings = []
    fid = 1

    # --- Cloud: listable buckets ---
    for f in extract_cloud(cloud_data):
        if f["status"] == "LISTABLE":
            cnt = f.get("object_count") or "?"
            findings.append({
                "id": fid, "severity": "CRITICAL",
                "title": f"Listable {f['service']} Bucket — {f['name']}",
                "description": f"The {f['service']} bucket \"{f['name']}\" is publicly listable, exposing {cnt} objects including potential configuration files and credentials.",
                "evidence": f"URL accessible and returned ListBucketResult with {cnt} keys.",
                "impact": "An attacker can enumerate and download all objects, potentially including API keys, source code, and database exports.",
                "remediation": f"Set the bucket ACL to private. Enable Block Public Access at the account level. Rotate any credentials found in exposed objects.",
            })
            fid += 1

    # --- Subdomain takeovers ---
    for f in extract_takeover(takeover_data):
        findings.append({
            "id": fid, "severity": f.get("severity","HIGH").upper(),
            "title": f"Subdomain Takeover — {f['subdomain']}",
            "description": f"{f['subdomain']} has a dangling CNAME pointing to an unclaimed {f.get('service','service')} endpoint. The resource is available for registration.",
            "evidence": f"CNAME: {f['subdomain']} → {f['cname_target']} [{f.get('fingerprint_matched','')} confirmed]",
            "impact": "An attacker can register the resource and serve arbitrary content under the target's domain, enabling phishing and credential theft.",
            "remediation": f"Delete the CNAME record for {f['subdomain']} immediately, or register the corresponding resource to prevent third-party takeover.",
        })
        fid += 1

    # --- GraphQL introspection ---
    api = extract_api(api_data)
    if api["introspection"]:
        for ep in api["graphql"]:
            if ep.get("introspection_enabled"):
                schema = ep.get("schema_summary", {})
                sensitive = schema.get("sensitive_mutations", [])
                sens_str = ", ".join(sensitive[:5]) if sensitive else "N/A"
                findings.append({
                    "id": fid, "severity": "HIGH",
                    "title": f"GraphQL Introspection Enabled — {ep['url']}",
                    "description": "The GraphQL endpoint has introspection enabled, exposing the full schema including sensitive mutations.",
                    "evidence": f"POST {ep['url']} with __schema query returned {schema.get('type_count','?')} types. Sensitive mutations: {sens_str}.",
                    "impact": "Attackers can map the full API surface and identify attack paths against sensitive operations without authentication.",
                    "remediation": "Disable introspection in production. Implement query depth limits and complexity analysis. Require authentication for all mutations.",
                })
                fid += 1

    # --- Missing DMARC ---
    dns = extract_dns(dns_data)
    if "MISSING" in dns["dmarc"]:
        domain = dns_data.get("domain","target.com") if dns_data else "target.com"
        findings.append({
            "id": fid, "severity": "HIGH",
            "title": "Missing DMARC Record",
            "description": f"The domain {domain} has no DMARC record, meaning there is no email authentication enforcement policy.",
            "evidence": f"dig TXT _dmarc.{domain} → NXDOMAIN",
            "impact": f"An attacker can send spoofed emails appearing to originate from @{domain}, enabling phishing attacks against employees and customers.",
            "remediation": "Publish a DMARC record starting with p=none for monitoring, then progress to p=quarantine and finally p=reject once SPF/DKIM are validated.",
        })
        fid += 1

    # --- Exposed Swagger ---
    if api["swagger"] > 0:
        findings.append({
            "id": fid, "severity": "MEDIUM",
            "title": "API Documentation Publicly Exposed",
            "description": f"{api['swagger']} Swagger/OpenAPI endpoint(s) are publicly accessible, documenting internal and admin endpoints.",
            "evidence": f"Swagger UI or openapi.json returned HTTP 200 with {api['swagger']} documented path(s).",
            "impact": "Provides attackers with a complete map of the API surface, significantly reducing reconnaissance effort.",
            "remediation": "Restrict access to API documentation to authenticated users only, or limit to internal network via IP allowlist.",
        })
        fid += 1

    # --- Missing security headers ---
    tech = extract_tech(tech_data)
    missing_hdrs = tech.get("sec_headers_missing", [])
    critical_hdrs = [h for h in missing_hdrs if h in ("Content-Security-Policy","Strict-Transport-Security")]
    if critical_hdrs:
        findings.append({
            "id": fid, "severity": "MEDIUM",
            "title": "Missing Critical Security Headers",
            "description": f"The following important security headers are absent: {', '.join(critical_hdrs)}.",
            "evidence": f"HTTP response headers inspected — {len(missing_hdrs)} of 8 recommended headers missing.",
            "impact": "Missing headers increase exposure to XSS, clickjacking, MIME sniffing, and referrer leakage attacks.",
            "remediation": "Configure the web server or CDN to emit all recommended security headers. Use securityheaders.com to verify.",
        })
        fid += 1

    # --- SPF softfail ---
    if "~all" in dns.get("spf", ""):
        findings.append({
            "id": fid, "severity": "LOW",
            "title": "SPF Record Uses Softfail (~all)",
            "description": "The SPF record ends with ~all (softfail), which means unauthorized senders are not rejected — only marked.",
            "evidence": f"SPF record: {dns['spf']}",
            "impact": "Emails from unauthorized sources may still reach recipients' inboxes, weakening anti-spoofing protection.",
            "remediation": "After validating all legitimate sending sources, change ~all to -all (hardfail) in the SPF record.",
        })
        fid += 1

    # Sort by severity
    findings.sort(key=lambda x: SEV_ORDER.get(x["severity"], 5))
    # Re-number after sort
    for i, f in enumerate(findings, 1):
        f["id"] = i

    return findings


# ── Section builders ────────────────────────────────────────────────────

def build_cover(doc, args):
    # Title banner table (dark navy)
    t = doc.add_table(rows=1, cols=1)
    set_col_widths(t, [9360])
    cell = t.cell(0, 0)
    set_cell_bg(cell, C["dark_blue"])
    set_cell_no_borders(cell)
    set_cell_margin(cell, top=200, bottom=200, left=280, right=280)

    p1 = cell.paragraphs[0]
    r1 = p1.add_run("RECONNAISSANCE & OSINT")
    r1.bold = True; r1.font.name = "Calibri"
    r1.font.size = Pt(16); r1.font.color.rgb = RGBColor(*C["accent_blue"])

    p2 = cell.add_paragraph()
    r2 = p2.add_run("Security Assessment Report")
    r2.bold = True; r2.font.name = "Calibri"
    r2.font.size = Pt(26); r2.font.color.rgb = RGBColor(*C["white"])

    p3 = cell.add_paragraph()
    r3 = p3.add_run("CONFIDENTIAL — AUTHORIZED USE ONLY")
    r3.font.name = "Calibri"; r3.font.size = Pt(9)
    r3.font.color.rgb = RGBColor(*C["mid_gray"])

    add_spacer(doc, 12)

    # Meta table
    meta_rows = [
        ("Target Domain",    args.domain),
        ("Organization",     args.org),
        ("Assessment Scope", args.scope),
        ("Assessment Type",  "Passive & Active Reconnaissance / OSINT"),
        ("Date",             str(date.today())),
        ("Analyst",          args.analyst),
        ("Authorization Ref",args.auth_ref),
        ("Classification",   "CONFIDENTIAL"),
        ("Skill Version",    "Recon & OSINT v4.0.0"),
    ]
    mt = doc.add_table(rows=len(meta_rows), cols=2)
    set_col_widths(mt, [2520, 6840])
    for i, (label, value) in enumerate(meta_rows):
        row = mt.rows[i]
        lc, vc = row.cells[0], row.cells[1]
        set_cell_bg(lc, C["dark_blue"])
        set_cell_bg(vc, C["light_gray"] if i % 2 == 0 else C["white"])
        set_cell_no_borders(lc)
        set_cell_borders(vc, C["mid_gray"], 3)
        para_in_cell(lc, label, bold=True, color=C["accent_blue"], size=19)
        para_in_cell(vc, value, color=C["text_dark"], size=19)

    add_page_break(doc)


def build_executive_summary(doc, findings, subs_data, cloud_data, api_data, dns_data, tech_data):
    heading_para(doc, "1. Executive Summary")

    # Auto summary sentence
    n_critical = sum(1 for f in findings if f["severity"] == "CRITICAL")
    n_high     = sum(1 for f in findings if f["severity"] == "HIGH")
    n_med      = sum(1 for f in findings if f["severity"] == "MEDIUM")
    total_subs = subs_data.get("total_discovered", 0) if subs_data else 0
    live_subs  = subs_data.get("total_resolved", 0)   if subs_data else 0

    summary_text = (
        f"Reconnaissance of {subs_data.get('domain','the target') if subs_data else 'the target'} identified "
        f"{total_subs} subdomains ({live_subs} live), with {n_critical} critical, "
        f"{n_high} high, and {n_med} medium severity findings. "
        f"Immediate action is required to address exposed cloud storage and subdomain takeover candidates."
        if findings else
        "No scan data was provided. Replace this paragraph with the engagement summary."
    )
    p = doc.add_paragraph()
    p.paragraph_format.space_after = Pt(10)
    r = p.add_run(summary_text)
    r.font.name = "Calibri"; r.font.size = Pt(10); r.font.color.rgb = RGBColor(*C["text_dark"])

    add_spacer(doc, 6)
    heading_para(doc, "Risk Score Summary", level=2)

    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("CRITICAL","HIGH","MEDIUM","LOW")}
    bg_colors = [C["critical"], C["high"], C["medium"], C["info"]]
    lt_colors  = [(253,237,235),(254,240,229),(254,252,232),(234,250,241)]

    rt = doc.add_table(rows=2, cols=4)
    set_col_widths(rt, [2250, 2250, 2250, 2250])
    labels = ["CRITICAL","HIGH","MEDIUM","LOW"]
    for i, label in enumerate(labels):
        c = rt.rows[0].cells[i]
        set_cell_bg(c, bg_colors[i]); set_cell_no_borders(c)
        para_in_cell(c, label, bold=True, color=C["white"], size=20,
                     align=WD_ALIGN_PARAGRAPH.CENTER)
    for i, label in enumerate(labels):
        c = rt.rows[1].cells[i]
        set_cell_bg(c, lt_colors[i]); set_cell_no_borders(c)
        para_in_cell(c, str(counts[label]), bold=True, color=bg_colors[i], size=28,
                     align=WD_ALIGN_PARAGRAPH.CENTER)

    add_spacer(doc, 10)
    heading_para(doc, "Asset Inventory Summary", level=2)

    cloud = extract_cloud(cloud_data)
    listable = sum(1 for f in cloud if f["status"] == "LISTABLE")
    accessible = sum(1 for f in cloud if f["status"] == "EXISTS_NO_ACCESS")
    api = extract_api(api_data)
    dns = extract_dns(dns_data)
    tech = extract_tech(tech_data)
    tak = subs_data.get("total_takeover_candidates", 0) if subs_data else 0

    spf_ok   = "✓" if dns["spf"] != "Not found" and "MISSING" not in dns["spf"] else "✗"
    dmarc_ok = "✓" if "MISSING" not in dns["dmarc"] else "✗"
    dkim_ok  = "✓" if "Not found" not in dns["dkim"] else "✗"

    inv_rows = [
        ("Subdomains Discovered",    f"{total_subs} total / {live_subs} live / {tak} takeover candidate(s)"),
        ("IP Ranges Identified",     "[Fill from ASN/WHOIS data]"),
        ("Cloud Assets Found",       f"S3/GCS/Azure — {listable} listable, {accessible} accessible (403)"),
        ("Open Services",            f"HTTP/HTTPS on {live_subs} live hosts"),
        ("Technology Stack",         f"{tech.get('server','Unknown')} / {tech.get('cms','—')} / {tech.get('cdn_waf','—')}"),
        ("APIs Discovered",          f"{api['live_api']} REST endpoint(s) / {len(api['graphql'])} GraphQL / {api['swagger']} Swagger doc(s)"),
        ("Email Security Posture",   f"SPF: {spf_ok}  DMARC: {dmarc_ok}  DKIM: {dkim_ok}"),
        ("Breached Accounts Found",  "[N/A — run breach_intel.py for credential data]"),
    ]
    it = doc.add_table(rows=len(inv_rows), cols=2)
    set_col_widths(it, [2520, 6480])
    for i, (label, value) in enumerate(inv_rows):
        lc, vc = it.rows[i].cells[0], it.rows[i].cells[1]
        bg = C["light_gray"] if i % 2 == 0 else C["white"]
        set_cell_bg(lc, bg); set_cell_bg(vc, bg)
        set_cell_borders(lc); set_cell_borders(vc)
        para_in_cell(lc, label, bold=True, size=19)
        para_in_cell(vc, value, size=19)

    add_page_break(doc)


def build_scope(doc, args):
    heading_para(doc, "2. Scope & Authorization")
    rows = [
        ("In-Scope Targets",   args.scope),
        ("Out-of-Scope",       args.out_of_scope),
        ("Assessment Window",  f"{str(date.today())} (date of scan)"),
        ("Authorization By",   args.auth_by),
        ("Methods Permitted",  "Passive OSINT, Active DNS Enumeration, Port Scanning, Tech Fingerprinting"),
        ("Methods Prohibited", "Exploitation, Credential Spraying, Social Engineering"),
    ]
    t = doc.add_table(rows=len(rows), cols=2)
    set_col_widths(t, [2520, 6480])
    for i, (label, value) in enumerate(rows):
        lc, vc = t.rows[i].cells[0], t.rows[i].cells[1]
        bg = C["light_gray"] if i % 2 == 0 else C["white"]
        set_cell_bg(lc, bg); set_cell_bg(vc, bg)
        set_cell_borders(lc); set_cell_borders(vc)
        para_in_cell(lc, label, bold=True, size=19)
        para_in_cell(vc, value, size=19)
    add_page_break(doc)


def build_assets(doc, subs_data, cloud_data):
    heading_para(doc, "3. Discovered Assets")

    # 3.1 Subdomain Inventory
    heading_para(doc, "3.1 Subdomain Inventory", level=2)
    p = doc.add_paragraph()
    r = p.add_run("Discovery methods: Certificate Transparency Logs, DNS Brute-Force, Permutation Engine, Zone Transfer Attempt.")
    r.font.name = "Calibri"; r.font.size = Pt(10); r.font.color.rgb = RGBColor(*C["text_dark"])
    add_spacer(doc, 4)

    sub_rows = extract_subdomains(subs_data)
    if not sub_rows:
        sub_rows = [{"subdomain": "[No data — run subdomain_enum.py]",
                     "ip":"—","ports":"—","status":"—","notes":"—"}]

    cols = ["Subdomain","IP Address","Port / Service","Status","Notes"]
    col_w = [2200, 1500, 1200, 1400, 3060]
    st = doc.add_table(rows=1 + len(sub_rows), cols=5)
    set_col_widths(st, col_w)
    # Header
    for i, h in enumerate(cols):
        c = st.rows[0].cells[i]
        set_cell_bg(c, C["accent_blue"]); set_cell_no_borders(c)
        para_in_cell(c, h, bold=True, color=C["white"], size=19)
    # Data
    for ri, row in enumerate(sub_rows):
        is_takeover = "TAKEOVER" in row["status"]
        bg = C["light_gray"] if ri % 2 == 0 else C["white"]
        vals = [row["subdomain"], row["ip"], row["ports"], row["status"], row["notes"]]
        for ci, val in enumerate(vals):
            c = st.rows[ri+1].cells[ci]
            set_cell_bg(c, bg); set_cell_borders(c)
            color = C["critical"] if (is_takeover and ci == 3) else C["text_dark"]
            bold = is_takeover and ci == 3
            para_in_cell(c, val, color=color, bold=bold, size=18)

    add_spacer(doc, 10)

    # 3.2 Infrastructure Map
    heading_para(doc, "3.2 Infrastructure Map", level=2)
    subs_domain = subs_data.get("domain","") if subs_data else ""
    infra_rows = [
        ("Primary IP Block",  "[Fill from ASN/WHOIS lookup]"),
        ("Cloud-Hosted",      f"[N subdomains behind CDN / cloud provider]"),
        ("On-Premise",        f"[N subdomains on company-owned ASN]"),
    ]
    it = doc.add_table(rows=len(infra_rows), cols=2)
    set_col_widths(it, [2520, 6480])
    for i, (label, value) in enumerate(infra_rows):
        lc, vc = it.rows[i].cells[0], it.rows[i].cells[1]
        bg = C["light_gray"] if i % 2 == 0 else C["white"]
        set_cell_bg(lc, bg); set_cell_bg(vc, bg)
        set_cell_borders(lc); set_cell_borders(vc)
        para_in_cell(lc, label, bold=True, size=19)
        para_in_cell(vc, value, size=19)

    add_spacer(doc, 10)

    # 3.3 Cloud Assets
    heading_para(doc, "3.3 Cloud Assets", level=2)
    cloud_rows = extract_cloud(cloud_data)
    if not cloud_rows:
        cloud_rows = [{"name":"[No data — run cloud_enum.py]",
                       "service":"—","status":"—","severity":"info","object_count":None}]

    cloud_cols = ["Bucket / Account","Service","Status","Risk"]
    cloud_w = [2800, 1560, 1600, 3400]
    ct = doc.add_table(rows=1 + len(cloud_rows), cols=4)
    set_col_widths(ct, cloud_w)
    for i, h in enumerate(cloud_cols):
        c = ct.rows[0].cells[i]
        set_cell_bg(c, C["accent_blue"]); set_cell_no_borders(c)
        para_in_cell(c, h, bold=True, color=C["white"], size=19)
    for ri, row in enumerate(cloud_rows):
        bg = C["light_gray"] if ri % 2 == 0 else C["white"]
        sev = row["severity"].upper()
        sev_color = SEV_COLOR.get(sev, C["text_dark"])
        obj = f" — {row['object_count']} objects exposed" if row.get("object_count") else ""
        risk_text = f"{sev}{obj}" if row["status"] == "LISTABLE" else f"Info — {row['status'].lower()}"
        vals = [row["name"], row["service"],
                ("✓ " if row["status"]=="LISTABLE" else "✗ ") + row["status"],
                risk_text]
        for ci, val in enumerate(vals):
            c = ct.rows[ri+1].cells[ci]
            set_cell_bg(c, bg); set_cell_borders(c)
            is_crit = (ci == 3 and sev == "CRITICAL")
            para_in_cell(c, val, color=sev_color if is_crit else C["text_dark"],
                         bold=is_crit, size=18)

    add_page_break(doc)


def build_findings(doc, findings):
    heading_para(doc, "4. Key Findings")

    if not findings:
        p = doc.add_paragraph()
        r = p.add_run("[No findings generated — provide scan output files to auto-populate this section]")
        r.italic = True; r.font.name = "Calibri"; r.font.size = Pt(10)
        r.font.color.rgb = RGBColor(*C["mid_gray"])
        add_page_break(doc)
        return

    for f in findings:
        sev = f["severity"]
        sev_color = SEV_COLOR.get(sev, C["mid_gray"])

        # Header bar: finding ID + title | severity badge
        ht = doc.add_table(rows=1, cols=2)
        set_col_widths(ht, [7560, 1800])
        lc, rc = ht.rows[0].cells[0], ht.rows[0].cells[1]
        set_cell_bg(lc, C["dark_blue"]); set_cell_no_borders(lc)
        set_cell_bg(rc, sev_color);      set_cell_no_borders(rc)
        set_cell_margin(lc, top=60, bottom=60, left=140, right=140)
        set_cell_margin(rc, top=60, bottom=60, left=140, right=140)
        para_in_cell(lc, f"  F-{f['id']:02d}  {f['title']}", bold=True,
                     color=C["white"], size=21)
        para_in_cell(rc, sev, bold=True, color=C["white"], size=21,
                     align=WD_ALIGN_PARAGRAPH.CENTER)

        # Detail rows
        detail_rows = [
            ("Description", f["description"]),
            ("Evidence",    f["evidence"]),
            ("Impact",      f["impact"]),
            ("Remediation", f["remediation"]),
        ]
        dt = doc.add_table(rows=len(detail_rows), cols=2)
        set_col_widths(dt, [2520, 6840])
        for i, (label, value) in enumerate(detail_rows):
            lc2, vc = dt.rows[i].cells[0], dt.rows[i].cells[1]
            bg = C["light_gray"] if i % 2 == 0 else C["white"]
            set_cell_bg(lc2, bg); set_cell_bg(vc, bg)
            set_cell_borders(lc2); set_cell_borders(vc)
            para_in_cell(lc2, label, bold=True, size=19)
            para_in_cell(vc, value, size=19)

        add_spacer(doc, 12)

    add_page_break(doc)


def build_tech(doc, tech_data):
    heading_para(doc, "5. Technology Stack")

    tech = extract_tech(tech_data)
    fav_str = f"{tech.get('favicon_hash','')} → Shodan: {tech.get('shodan_query','')}" if tech.get("favicon_hash") else "Not computed (use --favicon-hash flag)"

    stack_rows = [
        ("Web Server",         tech.get("server","Not detected")),
        ("Application / CMS",  tech.get("cms","Not detected")),
        ("Frameworks",         tech.get("framework","Not detected")),
        ("CDN / WAF",          tech.get("cdn_waf","Not detected")),
        ("TLS Version",        tech.get("tls","Unknown")),
        ("Favicon Hash (mmh3)",fav_str),
    ]
    st = doc.add_table(rows=len(stack_rows), cols=2)
    set_col_widths(st, [2520, 6480])
    for i, (label, value) in enumerate(stack_rows):
        lc, vc = st.rows[i].cells[0], st.rows[i].cells[1]
        bg = C["light_gray"] if i % 2 == 0 else C["white"]
        set_cell_bg(lc, bg); set_cell_bg(vc, bg)
        set_cell_borders(lc); set_cell_borders(vc)
        para_in_cell(lc, label, bold=True, size=19)
        para_in_cell(vc, value, size=19)

    add_spacer(doc, 10)
    heading_para(doc, "Security Header Assessment", level=2)

    present = tech.get("sec_headers_present", {})
    missing = tech.get("sec_headers_missing", [])
    hdr_desc = {
        "Strict-Transport-Security": "HSTS — Enforces HTTPS",
        "Content-Security-Policy": "CSP — Prevents XSS",
        "X-Content-Type-Options": "Prevents MIME sniffing",
        "X-Frame-Options": "Prevents clickjacking",
        "Referrer-Policy": "Controls referrer leakage",
        "Permissions-Policy": "Controls browser features",
        "Cross-Origin-Opener-Policy": "COOP",
        "Cross-Origin-Resource-Policy": "CORP",
    }
    all_hdrs = list(hdr_desc.keys())
    ht = doc.add_table(rows=1 + len(all_hdrs), cols=3)
    set_col_widths(ht, [3600, 1400, 4000])
    for i, h in enumerate(["Header","Status","Notes"]):
        c = ht.rows[0].cells[i]
        set_cell_bg(c, C["accent_blue"]); set_cell_no_borders(c)
        para_in_cell(c, h, bold=True, color=C["white"], size=19)
    for ri, hdr in enumerate(all_hdrs):
        bg = C["light_gray"] if ri % 2 == 0 else C["white"]
        if hdr in present:
            status_txt = "✓ Present"
            status_color = C["info"]
            note = present[hdr].get("value","") if isinstance(present[hdr], dict) else ""
        else:
            status_txt = "✗ Missing"
            status_color = C["critical"]
            note = hdr_desc.get(hdr,"")
        for ci, (val, color, bold) in enumerate([
            (hdr, C["text_dark"], False),
            (status_txt, status_color, True),
            (note, C["text_dark"], False),
        ]):
            c = ht.rows[ri+1].cells[ci]
            set_cell_bg(c, bg); set_cell_borders(c)
            para_in_cell(c, val, bold=bold, color=color, size=18)

    add_page_break(doc)


def build_dns(doc, dns_data):
    heading_para(doc, "6. DNS Analysis")
    heading_para(doc, "Email Security", level=2)

    dns = extract_dns(dns_data)
    rows = [
        ("SPF Record",    dns["spf"]),
        ("DMARC",         dns["dmarc"]),
        ("DKIM",          dns["dkim"]),
        ("Zone Transfer", dns["zone_transfer"]),
        ("DNSSEC",        dns["dnssec"]),
        ("CAA Record",    dns["caa"]),
    ]
    t = doc.add_table(rows=len(rows), cols=2)
    set_col_widths(t, [2520, 6480])
    for i, (label, value) in enumerate(rows):
        lc, vc = t.rows[i].cells[0], t.rows[i].cells[1]
        bg = C["light_gray"] if i % 2 == 0 else C["white"]
        set_cell_bg(lc, bg); set_cell_bg(vc, bg)
        set_cell_borders(lc); set_cell_borders(vc)
        is_warn = "MISSING" in value or "VULNERABLE" in value or "⚠" in value
        para_in_cell(lc, label, bold=True, size=19)
        para_in_cell(vc, value, size=19, color=C["critical"] if is_warn else C["text_dark"])

    add_page_break(doc)


def build_attack_surface(doc, findings, subs_data, api_data, cloud_data):
    heading_para(doc, "7. Attack Surface Summary")
    p = doc.add_paragraph()
    r = p.add_run("The following entry points were identified as highest priority for follow-on testing:")
    r.font.name = "Calibri"; r.font.size = Pt(10); r.font.color.rgb = RGBColor(*C["text_dark"])
    add_spacer(doc, 6)

    # Build entry point rows from findings
    entry_rows = []
    for f in findings:
        sev = f["severity"]
        if sev == "CRITICAL":
            next_step = "Immediate remediation required"
        elif "GraphQL" in f["title"]:
            next_step = "Skill 09 — API Security Testing"
        elif "Web" in f["title"] or "WordPress" in f["title"] or "Swagger" in f["title"]:
            next_step = "Skill 09 — Web Security Testing"
        elif "Cloud" in f["title"] or "S3" in f["title"] or "Bucket" in f["title"]:
            next_step = "Skill 10 — Cloud Security"
        elif "DNS" in f["title"] or "DMARC" in f["title"] or "SPF" in f["title"]:
            next_step = "Fix DNS/email security configuration"
        else:
            next_step = "Skill 02 — Vulnerability Scanner"
        entry_rows.append((f["title"].split("—")[0].strip(), f["title"].split("—")[-1].strip(),
                           sev, next_step))

    if not entry_rows:
        entry_rows = [("No findings","—","INFO","Provide scan data to auto-populate")]

    cols = ["Entry Point","Asset","Priority","Next Step"]
    col_w = [2200, 2400, 1600, 3160]
    at = doc.add_table(rows=1 + len(entry_rows), cols=4)
    set_col_widths(at, col_w)
    for i, h in enumerate(cols):
        c = at.rows[0].cells[i]
        set_cell_bg(c, C["accent_blue"]); set_cell_no_borders(c)
        para_in_cell(c, h, bold=True, color=C["white"], size=19)
    for ri, (entry, asset, sev, nextstep) in enumerate(entry_rows):
        sev_color = SEV_COLOR.get(sev, C["mid_gray"])
        bg = C["light_gray"] if ri % 2 == 0 else C["white"]
        for ci, (val, color, bold) in enumerate([
            (entry,   C["text_dark"], False),
            (asset,   C["text_dark"], False),
            (sev,     C["white"],     True),
            (nextstep,C["text_dark"], False),
        ]):
            c = at.rows[ri+1].cells[ci]
            set_cell_bg(c, sev_color if ci == 2 else bg)
            set_cell_borders(c)
            para_in_cell(c, val, bold=bold, color=color, size=18)

    add_spacer(doc, 10)
    heading_para(doc, "Recommended Next Steps", level=2)

    # Build actionable steps from findings by severity
    steps = []
    for f in findings:
        sev = f["severity"]
        prefix = {"CRITICAL":"IMMEDIATE","HIGH":"HIGH","MEDIUM":"MEDIUM","LOW":"LOW"}.get(sev,"")
        steps.append(f"{prefix}: {f['remediation']}")
    if not steps:
        steps = ["Provide scan output files to auto-generate remediation steps."]

    for step in steps:
        p2 = doc.add_paragraph(style="List Bullet")
        r2 = p2.add_run(step)
        r2.font.name = "Calibri"; r2.font.size = Pt(10)
        r2.font.color.rgb = RGBColor(*C["text_dark"])

    add_page_break(doc)


def build_appendix(doc, args):
    heading_para(doc, "Appendix A — Commands Run")
    p = doc.add_paragraph()
    r = p.add_run("All commands below were executed within the authorized scope defined in Section 2.")
    r.font.name = "Calibri"; r.font.size = Pt(10); r.font.color.rgb = RGBColor(*C["text_dark"])
    add_spacer(doc, 6)

    domain = args.domain
    org    = args.org

    cmd_sections = [
        ("Subdomain Enumeration", [
            f"python scripts/subdomain_enum.py -d {domain} --passive-only -o subs_passive.json",
            f"python scripts/subdomain_enum.py -d {domain} -w resources/common_subdomains.txt --permutations -t 30 -o subs_full.json",
        ]),
        ("DNS Reconnaissance", [
            f"python scripts/dns_recon.py -d {domain} -o dns_report.json",
        ]),
        ("Subdomain Takeover Scan", [
            "python scripts/takeover_scan.py --input subs_full.json -o takeover_report.json",
        ]),
        ("Cloud Asset Discovery", [
            f'python scripts/cloud_enum.py --org "{org}" -d {domain} --asn-map -o cloud.json',
        ]),
        ("Technology Fingerprinting", [
            f"python scripts/tech_fingerprint.py -u https://{domain} --favicon-hash -o tech.json",
        ]),
        ("API Reconnaissance", [
            f"python scripts/api_recon.py -d {domain} -o api_report.json",
        ]),
    ]

    for section_title, cmds in cmd_sections:
        heading_para(doc, section_title, level=2)
        for cmd in cmds:
            p2 = doc.add_paragraph()
            p2.paragraph_format.space_after = Pt(3)
            pPr = p2._p.get_or_add_pPr()
            shd = OxmlElement("w:shd")
            shd.set(qn("w:val"), "clear")
            shd.set(qn("w:color"), "auto")
            shd.set(qn("w:fill"), "1E1E2E")
            pPr.append(shd)
            r2 = p2.add_run(cmd)
            r2.font.name = "Courier New"; r2.font.size = Pt(9)
            r2.font.color.rgb = RGBColor(168, 255, 120)
        add_spacer(doc, 4)

    add_spacer(doc, 10)
    heading_para(doc, "Appendix B — References")
    refs = [
        "OWASP Testing Guide — Information Gathering: https://owasp.org/www-project-web-security-testing-guide/",
        "MITRE ATT&CK — Reconnaissance (TA0043): https://attack.mitre.org/tactics/TA0043/",
        "can-i-take-over-xyz: https://github.com/EdOverflow/can-i-take-over-xyz",
        "Certificate Transparency: https://crt.sh/",
        "JA4+ Network Fingerprinting: https://github.com/FoxIO-LLC/ja4",
        "HaveIBeenPwned API: https://haveibeenpwned.com/API/v3",
    ]
    for ref in refs:
        p3 = doc.add_paragraph(style="List Bullet")
        r3 = p3.add_run(ref)
        r3.font.name = "Calibri"; r3.font.size = Pt(10)
        r3.font.color.rgb = RGBColor(*C["text_dark"])


# ── Main ────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Recon & OSINT Report Generator v4.0 — fills the Word template from scan JSON outputs",
        epilog="https://github.com/Masriyan/Claude-Code-CyberSecurity-Skill",
    )
    # Engagement metadata
    parser.add_argument("--domain",      required=True,  help="Target domain (e.g. target.com)")
    parser.add_argument("--org",         default="[Organization Name]", help="Organization name")
    parser.add_argument("--analyst",     default="[Analyst Name]",      help="Analyst name")
    parser.add_argument("--scope",       default="[Agreed scope]",      help="Assessment scope")
    parser.add_argument("--auth-ref",    default="[Auth Ref]",          help="Authorization letter / ticket ref")
    parser.add_argument("--auth-by",     default="[Name, Title, Company]", help="Who authorized the assessment")
    parser.add_argument("--out-of-scope",default="None specified",      help="Out-of-scope items")
    # Scan JSON inputs (all optional)
    parser.add_argument("--subs",     help="subdomain_enum.py JSON output")
    parser.add_argument("--dns",      help="dns_recon.py JSON output")
    parser.add_argument("--takeover", help="takeover_scan.py JSON output")
    parser.add_argument("--cloud",    help="cloud_enum.py JSON output")
    parser.add_argument("--api",      help="api_recon.py JSON output")
    parser.add_argument("--tech",     help="tech_fingerprint.py JSON output (single URL)")
    # Output
    parser.add_argument("--output", "-o", default="recon_report.docx", help="Output .docx filename")
    args = parser.parse_args()

    print(f"[*] Recon & OSINT Report Generator v4.0")
    print(f"[*] Target: {args.domain}  |  Org: {args.org}")

    # Load all scan data
    subs_data     = load_json(args.subs)
    dns_data      = load_json(args.dns)
    takeover_data = load_json(args.takeover)
    cloud_data    = load_json(args.cloud)
    api_data      = load_json(args.api)
    tech_data     = load_json(args.tech)

    for label, data, path in [
        ("Subdomains",  subs_data,     args.subs),
        ("DNS",         dns_data,      args.dns),
        ("Takeover",    takeover_data, args.takeover),
        ("Cloud",       cloud_data,    args.cloud),
        ("API",         api_data,      args.api),
        ("Tech",        tech_data,     args.tech),
    ]:
        status = "✓ loaded" if data else f"✗ not provided{' (file not found)' if path else ''}"
        print(f"    {label:12s} {status}")

    # Auto-generate findings from scan data
    findings = auto_findings(subs_data, dns_data, cloud_data, api_data, tech_data, takeover_data)
    print(f"[*] Auto-generated {len(findings)} finding(s)")

    # Build document
    doc = Document()

    # Page margins (US Letter, 0.5" margins)
    for section in doc.sections:
        section.page_width  = 12240  # twips
        section.page_height = 15840
        section.left_margin   = 900
        section.right_margin  = 900
        section.top_margin    = 720
        section.bottom_margin = 720

    # Add header (every page)
    header = doc.sections[0].header
    ht = header.add_table(rows=1, cols=2, width=Inches(9.1))
    set_col_widths(ht, [6000, 3360])
    lc, rc = ht.rows[0].cells[0], ht.rows[0].cells[1]
    set_cell_no_borders(lc); set_cell_no_borders(rc)
    # Bottom border on header cells
    for cell in (lc, rc):
        tc = cell._tc
        tcPr = tc.get_or_add_tcPr()
        tcB = OxmlElement("w:tcBorders")
        bot = OxmlElement("w:bottom")
        bot.set(qn("w:val"), "single"); bot.set(qn("w:sz"), "8")
        bot.set(qn("w:space"), "1"); bot.set(qn("w:color"), rgb_hex(C["accent_blue"]))
        tcB.append(bot)
        tcPr.append(tcB)
    para_in_cell(lc, "Reconnaissance & OSINT — Security Assessment Report", size=16, color=C["mid_gray"])
    para_in_cell(rc, "CONFIDENTIAL", bold=True, size=16, color=C["critical"], align=WD_ALIGN_PARAGRAPH.RIGHT)

    # Add footer (every page)
    footer = doc.sections[0].footer
    fp = footer.paragraphs[0]
    fp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
    from docx.oxml.ns import nsmap
    from docx.opc.constants import RELATIONSHIP_TYPE as RT
    # Page number via XML field
    fld = OxmlElement("w:fldChar")
    fld.set(qn("w:fldCharType"), "begin")
    fp._p.append(fld)
    instrText = OxmlElement("w:instrText")
    instrText.text = " PAGE "
    fp._p.append(instrText)
    fld2 = OxmlElement("w:fldChar")
    fld2.set(qn("w:fldCharType"), "end")
    fp._p.append(fld2)
    r_footer = fp.add_run(f"  © {date.today().year} — Recon & OSINT Skill v4.0.0")
    r_footer.font.name = "Calibri"; r_footer.font.size = Pt(8)
    r_footer.font.color.rgb = RGBColor(*C["mid_gray"])

    # Build all sections
    print("[*] Building report sections...")
    build_cover(doc, args)
    build_executive_summary(doc, findings, subs_data, cloud_data, api_data, dns_data, tech_data)
    build_scope(doc, args)
    build_assets(doc, subs_data, cloud_data)
    build_findings(doc, findings)
    build_tech(doc, tech_data)
    build_dns(doc, dns_data)
    build_attack_surface(doc, findings, subs_data, api_data, cloud_data)
    build_appendix(doc, args)

    doc.save(args.output)
    print(f"[✓] Report saved → {args.output}")


if __name__ == "__main__":
    main()
