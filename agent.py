"""
AlayaCare Threat Intelligence Agent
====================================
A purpose-built threat intel agent that monitors threats relevant to
AlayaCare's specific context: B2B SaaS, healthcare/PHI, AWS, Canada/US/AU/BR.

Pipeline:
  1. Collect raw threat data from multiple OSINT sources
  2. Pre-filter with deterministic rules (cheap, fast)
  3. LLM reasoning layer (Claude) scores relevance + writes analyst notes
  4. Emit scored findings to findings.json for the dashboard

Usage:
  export ANTHROPIC_API_KEY=sk-ant-...
  python agent.py
  open dashboard.html
"""

from __future__ import annotations

import json
import os
import sys
import time
import urllib.request
import urllib.error
import xml.etree.ElementTree as ET
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Any

try:
    from anthropic import Anthropic
except ImportError:
    print("[!] Missing dependency. Run: pip install anthropic")
    sys.exit(1)


# ---------------------------------------------------------------------------
# COMPANY PROFILE — drives every relevance decision the agent makes.
# In a real deployment this would live in a config file owned by the security
# team. Keeping it inline here so the interviewer can see the reasoning.
# ---------------------------------------------------------------------------
COMPANY_PROFILE = {
    "name": "AlayaCare",
    "industry": "Home healthcare SaaS (B2B)",
    "data_sensitivity": "PHI (Protected Health Information), PII",
    "compliance": ["SOC 2", "HITRUST", "HIPAA (via customers)", "PIPEDA"],
    "regions": ["Canada", "United States", "Australia", "Brazil"],
    "tech_stack_keywords": [
        "aws", "amazon web services", "s3", "ec2", "rds", "lambda", "iam",
        "cloudfront", "route 53", "api gateway",
        "saas", "multi-tenant", "cloud",
        "python", "node.js", "react",
        "postgresql", "redis", "elasticsearch",
        "okta", "auth0", "sso", "saml", "oauth",
    ],
    "sector_keywords": [
        "healthcare", "health care", "phi", "ehr", "emr", "patient",
        "home care", "home health", "medical", "hipaa",
    ],
    "lookalike_domains_to_check": [
        "alyacare.com", "alayacarre.com", "alayacare-login.com",
        "alaya-care.com", "alayacare.net", "alayacare.support",
        "alayacare-portal.com", "alayacare.help",
    ],
}


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    source: str               # e.g. "CISA KEV", "NVD", "Healthcare News", "Typosquat"
    title: str
    summary: str
    url: str
    published: str            # ISO timestamp
    raw_severity: str = ""    # severity from the source if any
    relevance_score: int = 0  # 0–100, set by LLM
    severity: str = "INFO"    # CRITICAL / HIGH / MEDIUM / LOW / INFO
    why_it_matters: str = ""  # LLM-written analyst note
    recommended_action: str = ""
    tags: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Collectors — each returns a list[Finding] with no scoring yet
# ---------------------------------------------------------------------------
def _http_get(url: str, timeout: int = 15) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "AlayaCare-ThreatAgent/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def collect_cisa_kev(limit: int = 15) -> list[Finding]:
    """CISA Known Exploited Vulnerabilities catalog — vulns being actively exploited in the wild."""
    print("[*] Collecting CISA KEV catalog...")
    url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        data = json.loads(_http_get(url))
    except Exception as e:
        print(f"    [!] CISA KEV fetch failed: {e}")
        return []

    vulns = data.get("vulnerabilities", [])
    # KEV is sorted oldest-first; reverse to get freshest exploited vulns
    vulns = list(reversed(vulns))[:limit]

    findings = []
    for v in vulns:
        findings.append(Finding(
            source="CISA KEV",
            title=f"{v.get('cveID', '')}: {v.get('vulnerabilityName', '')}",
            summary=(
                f"Vendor: {v.get('vendorProject', '')}. Product: {v.get('product', '')}. "
                f"{v.get('shortDescription', '')} "
                f"Required action: {v.get('requiredAction', '')}"
            ),
            url=f"https://nvd.nist.gov/vuln/detail/{v.get('cveID', '')}",
            published=v.get("dateAdded", ""),
            raw_severity="KEV (actively exploited)",
        ))
    print(f"    [+] {len(findings)} KEV entries")
    return findings


def collect_nvd_recent(limit: int = 15) -> list[Finding]:
    """Recent high-severity CVEs from NVD."""
    print("[*] Collecting recent NVD CVEs...")
    # NVD's 2.0 API — last 7 days, CVSS >= 7.0
    from datetime import timedelta
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=7)
    url = (
        "https://services.nvd.nist.gov/rest/json/cves/2.0"
        f"?pubStartDate={start.strftime('%Y-%m-%dT%H:%M:%S.000')}"
        f"&pubEndDate={end.strftime('%Y-%m-%dT%H:%M:%S.000')}"
        f"&cvssV3Severity=HIGH&resultsPerPage={limit}"
    )
    try:
        data = json.loads(_http_get(url, timeout=30))
    except Exception as e:
        print(f"    [!] NVD fetch failed: {e}")
        return []

    findings = []
    for item in data.get("vulnerabilities", [])[:limit]:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "")
        descs = cve.get("descriptions", [])
        desc = next((d.get("value", "") for d in descs if d.get("lang") == "en"), "")
        metrics = cve.get("metrics", {}).get("cvssMetricV31") or cve.get("metrics", {}).get("cvssMetricV30") or []
        score = ""
        if metrics:
            score = str(metrics[0].get("cvssData", {}).get("baseScore", ""))
        findings.append(Finding(
            source="NVD",
            title=f"{cve_id}",
            summary=desc[:600],
            url=f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            published=cve.get("published", ""),
            raw_severity=f"CVSS {score}" if score else "HIGH",
        ))
    print(f"    [+] {len(findings)} recent high-severity CVEs")
    return findings


def collect_healthcare_news(limit: int = 10) -> list[Finding]:
    """Healthcare cybersecurity news from The HIPAA Journal RSS feed."""
    print("[*] Collecting healthcare breach news...")
    url = "https://www.hipaajournal.com/feed/"
    try:
        xml_bytes = _http_get(url)
    except Exception as e:
        print(f"    [!] Healthcare news fetch failed: {e}")
        return []

    findings = []
    try:
        root = ET.fromstring(xml_bytes)
        for item in root.iter("item"):
            title = (item.findtext("title") or "").strip()
            link = (item.findtext("link") or "").strip()
            desc = (item.findtext("description") or "").strip()
            pub = (item.findtext("pubDate") or "").strip()
            # Strip HTML tags from description crudely
            import re
            desc_clean = re.sub(r"<[^>]+>", "", desc)[:500]
            findings.append(Finding(
                source="Healthcare News",
                title=title,
                summary=desc_clean,
                url=link,
                published=pub,
            ))
            if len(findings) >= limit:
                break
    except Exception as e:
        print(f"    [!] RSS parse failed: {e}")
        return []

    print(f"    [+] {len(findings)} healthcare news items")
    return findings


def collect_typosquats() -> list[Finding]:
    """Check whether known lookalike domains are registered (potential phishing prep).

    Uses DNS resolution as the simplest signal: if the domain resolves, it exists.
    A real implementation would use certificate transparency logs (crt.sh) and
    WHOIS, but DNS alone gives us a defensible demo signal.
    """
    print("[*] Checking lookalike domains via DNS...")
    import socket

    findings = []
    for domain in COMPANY_PROFILE["lookalike_domains_to_check"]:
        try:
            ip = socket.gethostbyname(domain)
            # Domain resolves — it's registered and pointing somewhere
            findings.append(Finding(
                source="Typosquat",
                title=f"Lookalike domain registered: {domain}",
                summary=(
                    f"The domain '{domain}' resolves to {ip}. This is a potential "
                    f"phishing or brand-impersonation domain that mimics alayacare.com. "
                    f"Recommend adding to email gateway block list and monitoring for "
                    f"phishing campaigns targeting AlayaCare staff or customers."
                ),
                url=f"http://{domain}",
                published=datetime.now(timezone.utc).isoformat(),
                raw_severity="Lookalike domain active",
            ))
        except socket.gaierror:
            # Doesn't resolve — not currently a threat
            continue
        except Exception:
            continue

    print(f"    [+] {len(findings)} active lookalike domains")
    return findings


# ---------------------------------------------------------------------------
# Pre-filter — deterministic rules to cheaply drop obvious noise before LLM
# ---------------------------------------------------------------------------
def prefilter(findings: list[Finding]) -> list[Finding]:
    """Drop findings with no plausible connection to AlayaCare's stack or sector.

    This saves LLM tokens and demonstrates layered analysis (cheap rules first,
    expensive reasoning second) — a real-world SOC pattern.
    """
    print("[*] Pre-filtering with deterministic rules...")
    keep = []
    stack_kw = [k.lower() for k in COMPANY_PROFILE["tech_stack_keywords"]]
    sector_kw = [k.lower() for k in COMPANY_PROFILE["sector_keywords"]]

    for f in findings:
        # Always keep typosquats and CISA KEV (high signal sources)
        if f.source in ("Typosquat", "CISA KEV"):
            keep.append(f)
            continue

        haystack = (f.title + " " + f.summary).lower()
        if any(kw in haystack for kw in stack_kw) or any(kw in haystack for kw in sector_kw):
            keep.append(f)

    print(f"    [+] {len(keep)} of {len(findings)} findings passed pre-filter")
    return keep


# ---------------------------------------------------------------------------
# LLM reasoning layer — Claude scores each finding for AlayaCare relevance
# ---------------------------------------------------------------------------
def _load_api_key() -> str | None:
    """Load the Anthropic API key, preferring .env over shell environment.

    Why .env over `export`:
      - `export FOO=bar` in a shell lands in ~/.bash_history / ~/.zsh_history
        in plaintext. .env files do not.
      - .env is gitignored, so it can't be accidentally committed.
      - chmod 600 .env restricts reads to the file owner.

    Lookup order:
      1. .env file in the script's directory  (preferred for local dev)
      2. ANTHROPIC_API_KEY environment variable  (CI/CD, Lambda, etc.)
    """
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if os.path.exists(env_path):
        try:
            with open(env_path) as fp:
                for line in fp:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    if k.strip() == "ANTHROPIC_API_KEY":
                        return v.strip().strip('"').strip("'")
        except Exception:
            pass
    return os.environ.get("ANTHROPIC_API_KEY")


LLM_SYSTEM_PROMPT = f"""You are a threat intelligence analyst working for AlayaCare's security team.

Company profile:
- Name: {COMPANY_PROFILE['name']}
- Industry: {COMPANY_PROFILE['industry']}
- Data sensitivity: {COMPANY_PROFILE['data_sensitivity']}
- Compliance: {', '.join(COMPANY_PROFILE['compliance'])}
- Regions: {', '.join(COMPANY_PROFILE['regions'])}
- Tech stack: AWS-based multi-tenant SaaS

Your job: given a single threat intelligence item, decide how relevant it is
to AlayaCare specifically and write a brief analyst note.

Respond ONLY with a JSON object — no markdown, no preamble — with these keys:
  relevance_score: int 0-100 (how relevant to AlayaCare specifically)
  severity: one of "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"
  why_it_matters: 1-2 sentence analyst note explaining the AlayaCare-specific impact
  recommended_action: one short, concrete action for the security team
  tags: array of 1-4 short tags (e.g. ["AWS", "PHI", "Ransomware"])

Be honest — score low when the connection is weak. Score high only when
there is a real, defensible link to AlayaCare's stack, sector, or data."""


def score_with_claude(client: Anthropic, f: Finding) -> Finding:
    """Have Claude assess one finding."""
    user_msg = (
        f"Source: {f.source}\n"
        f"Title: {f.title}\n"
        f"Raw severity: {f.raw_severity}\n"
        f"Summary: {f.summary}\n"
    )
    try:
        resp = client.messages.create(
            model="claude-opus-4-7",
            max_tokens=500,
            system=LLM_SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user_msg}],
        )
        text = resp.content[0].text.strip()
        # Strip code fences if Claude added them despite instructions
        if text.startswith("```"):
            text = text.strip("`")
            if text.startswith("json"):
                text = text[4:].strip()
        data = json.loads(text)
        f.relevance_score = int(data.get("relevance_score", 0))
        f.severity = data.get("severity", "INFO")
        f.why_it_matters = data.get("why_it_matters", "")
        f.recommended_action = data.get("recommended_action", "")
        f.tags = data.get("tags", [])
    except Exception as e:
        # Never let a single bad finding kill the run
        f.why_it_matters = f"[LLM scoring failed: {e}]"
        f.severity = "INFO"
    return f


def reason_about_findings(findings: list[Finding]) -> list[Finding]:
    api_key = _load_api_key()
    if not api_key:
        print("[!] ANTHROPIC_API_KEY not set — falling back to keyword-only scoring.")
        return _fallback_score(findings)

    client = Anthropic(api_key=api_key)
    print(f"[*] LLM reasoning over {len(findings)} findings (this is the slow step)...")
    scored = []
    for i, f in enumerate(findings, 1):
        print(f"    [{i}/{len(findings)}] {f.title[:70]}")
        scored.append(score_with_claude(client, f))
        time.sleep(0.3)  # be polite to the API
    return scored


def _fallback_score(findings: list[Finding]) -> list[Finding]:
    """Deterministic scoring used when no API key is set — keeps demo runnable."""
    stack_kw = [k.lower() for k in COMPANY_PROFILE["tech_stack_keywords"]]
    sector_kw = [k.lower() for k in COMPANY_PROFILE["sector_keywords"]]
    for f in findings:
        haystack = (f.title + " " + f.summary).lower()
        score = 30
        tags = []
        if any(kw in haystack for kw in sector_kw):
            score += 35
            tags.append("Healthcare")
        if any(kw in haystack for kw in stack_kw):
            score += 25
            tags.append("Stack-match")
        if f.source == "CISA KEV":
            score += 10
            tags.append("Actively exploited")
        if f.source == "Typosquat":
            score = 75
            tags = ["Phishing", "Brand impersonation"]
        f.relevance_score = min(score, 100)
        f.severity = (
            "HIGH" if score >= 75 else
            "MEDIUM" if score >= 50 else
            "LOW" if score >= 30 else "INFO"
        )
        f.why_it_matters = "(Heuristic scoring — set ANTHROPIC_API_KEY for full LLM analysis.)"
        f.recommended_action = "Review and triage."
        f.tags = tags
    return findings


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def main() -> None:
    print("=" * 60)
    print(f"  AlayaCare Threat Intelligence Agent")
    print(f"  Run: {datetime.now(timezone.utc).isoformat()}")
    print("=" * 60)

    raw: list[Finding] = []
    raw += collect_cisa_kev()
    raw += collect_nvd_recent()
    raw += collect_healthcare_news()
    raw += collect_typosquats()

    print(f"\n[=] Total raw findings: {len(raw)}")

    filtered = prefilter(raw)
    scored = reason_about_findings(filtered)

    # Sort by relevance, descending
    scored.sort(key=lambda f: f.relevance_score, reverse=True)

    output = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "company": COMPANY_PROFILE["name"],
        "total_collected": len(raw),
        "total_after_filter": len(filtered),
        "findings": [asdict(f) for f in scored],
    }

    out_path = os.path.join(os.path.dirname(__file__), "findings.json")
    with open(out_path, "w") as fp:
        json.dump(output, fp, indent=2)

    print(f"\n[+] Wrote {len(scored)} scored findings to {out_path}")
    print(f"[+] Open dashboard.html in a browser to view the briefing.\n")

    # Console summary
    print("Top 5 by relevance:")
    for f in scored[:5]:
        print(f"  [{f.severity:8}] {f.relevance_score:3}/100  {f.title[:75]}")


if __name__ == "__main__":
    main()
