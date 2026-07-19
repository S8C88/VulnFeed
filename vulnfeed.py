#!/usr/bin/env python3
"""VulnFeed — CVE-to-ExploitDB Mapper.

Queries the NVD API for recent CVEs, cross-references against a local
ExploitDB CSV, and outputs matched pairs.
"""

import argparse
import csv
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import requests
except ImportError:
    print("VulnFeed requires 'requests'. Install with: pip install requests")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CACHE_DIR = Path.home() / ".vulnfeed_cache"
CACHE_TTL_SECONDS = 86400  # 24 hours
NVD_BASE = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Rate limits: no key = 5 req / 30s, with key = 50 req / 30s
RATE_LIMIT_WINDOW = 30  # seconds
RATE_LIMIT_NO_KEY = 5
RATE_LIMIT_WITH_KEY = 50

DEFAULT_EXPLOITDB_PATH = Path("exploitdb.csv")

# ANSI colour helpers
_RED = "\033[91m"
_GREEN = "\033[92m"
_YELLOW = "\033[93m"
_CYAN = "\033[96m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


def _color(text: str, code: str, bold: bool = False) -> str:
    if not sys.stdout.isatty():
        return text
    b = _BOLD if bold else ""
    return f"{b}{code}{text}{_RESET}"


def red(text: str, bold: bool = False) -> str:
    return _color(text, _RED, bold)


def green(text: str, bold: bool = False) -> str:
    return _color(text, _GREEN, bold)


def yellow(text: str, bold: bool = False) -> str:
    return _color(text, _YELLOW, bold)


def cyan(text: str, bold: bool = False) -> str:
    return _color(text, _CYAN, bold)


# ---------------------------------------------------------------------------
# Caching
# ---------------------------------------------------------------------------

def _cache_path(cve_id: str = None) -> Path:
    """Return the cache file for a single CVE or the 'recent' bulk cache."""
    if cve_id:
        safe = cve_id.replace("CVE-", "").replace("-", "_")
        return CACHE_DIR / f"{safe}.json"
    return CACHE_DIR / "recent.json"


def _cache_hit(path: Path, ttl: int = CACHE_TTL_SECONDS) -> bool:
    if not path.exists():
        return False
    age = time.time() - path.stat().st_mtime
    return age < ttl


def _read_cache(path: Path):
    with open(path, "r") as f:
        return json.load(f)


def _write_cache(path: Path, data):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    with open(path, "w") as f:
        json.dump(data, f, indent=2)


# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    """Sliding-window rate limiter for the NVD API."""

    def __init__(self, max_requests: int, window: int = RATE_LIMIT_WINDOW):
        self.max_requests = max_requests
        self.window = window
        self.timestamps: list[float] = []

    def wait(self):
        now = time.time()
        # Purge timestamps outside the window
        cutoff = now - self.window
        self.timestamps = [t for t in self.timestamps if t > cutoff]
        if len(self.timestamps) >= self.max_requests:
            sleep_until = self.timestamps[0] + self.window
            sleep_for = sleep_until - now
            if sleep_for > 0:
                print(yellow(f"  Rate limit reached — sleeping {sleep_for:.1f}s"))
                time.sleep(sleep_for)
                # Recalculate after sleep
                now = time.time()
                cutoff = now - self.window
                self.timestamps = [t for t in self.timestamps if t > cutoff]
        self.timestamps.append(time.time())


# ---------------------------------------------------------------------------
# NVD API helpers
# ---------------------------------------------------------------------------

def _build_nvd_url(cve_id: str = None, days_back: int = 7) -> str:
    """Build NVD API URL for a specific CVE or a date-range query."""
    if cve_id:
        return f"{NVD_BASE}?cveId={cve_id}"
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days_back)
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    return (
        f"{NVD_BASE}"
        f"?pubStartDate={start.strftime(fmt)}"
        f"&pubEndDate={end.strftime(fmt)}"
    )


def _fetch_nvd(url: str, api_key: str = None, limiter: RateLimiter = None):
    """Fetch from NVD API with optional rate limiting and API key."""
    headers = {}
    if api_key:
        headers["apiKey"] = api_key
    if limiter:
        limiter.wait()
    resp = requests.get(url, headers=headers, timeout=30)
    resp.raise_for_status()
    return resp.json()


def _extract_cves(data: dict) -> list[dict]:
    """Normalise NVD API response into a flat list of CVE dicts."""
    vulnerabilities = data.get("vulnerabilities", [])
    results = []
    for vuln in vulnerabilities:
        cve = vuln.get("cve", {})
        cve_id = cve.get("id", "")
        descriptions = cve.get("descriptions", [])
        en_desc = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"), ""
        )
        metrics = cve.get("metrics", {})
        cvss_score = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics:
                try:
                    cvss_score = metrics[key][0]["cvssData"]["baseScore"]
                except (KeyError, IndexError, TypeError):
                    pass
                break
        published = cve.get("published", "")
        results.append({
            "id": cve_id,
            "description": en_desc[:500],
            "cvss": cvss_score,
            "published": published,
        })
    return results


# ---------------------------------------------------------------------------
# ExploitDB CSV parsing
# ---------------------------------------------------------------------------

def _parse_exploitdb_csv(path: Path) -> list[dict]:
    """Parse ExploitDB CSV into a list of dicts."""
    entries = []
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            entries.append(row)
    return entries


def _build_cve_exploit_index(entries: list[dict]) -> dict[str, list[dict]]:
    """Build a dict mapping CVE ID → list of matching ExploitDB entries.

    The ExploitDB CSV typically has a column named 'cve' or 'cves' that
    contains a comma-separated list of CVE IDs.
    """
    index: dict[str, list[dict]] = {}
    cve_col = None
    if entries:
        for col in ("cve", "cves", "CVE", "CVES", "cve_id", "CVE ID"):
            if col in entries[0]:
                cve_col = col
                break
    if not cve_col:
        # Try common positional pattern: look for column containing "CVE"
        for col in entries[0]:
            if "cve" in col.lower():
                cve_col = col
                break
    if not cve_col:
        print(yellow("  Could not detect CVE column in ExploitDB CSV"))
        return index

    for entry in entries:
        raw = entry.get(cve_col, "")
        if not raw:
            continue
        # Extract all CVE-XXXX-XXXXX patterns
        found = re.findall(r"CVE-\d{4}-\d{4,}", raw, re.IGNORECASE)
        for cve_id in found:
            cve_id = cve_id.upper()
            index.setdefault(cve_id, []).append(entry)
    return index


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------

def match_cves_to_exploitdb(
    cves: list[dict], exploitdb_path: Path
) -> list[dict]:
    """Cross-reference CVEs against ExploitDB entries.

    Returns list of dicts with keys: cve_id, description, cvss, published,
    exploitdb_entries (list of matched rows).
    """
    if not exploitdb_path.exists():
        print(red(f"ExploitDB CSV not found: {exploitdb_path}", bold=True))
        return []

    entries = _parse_exploitdb_csv(exploitdb_path)
    index = _build_cve_exploit_index(entries)

    matched = []
    for cve in cves:
        cve_id = cve["id"]
        hits = index.get(cve_id, [])
        if hits:
            matched.append({
                "cve_id": cve_id,
                "description": cve["description"],
                "cvss": cve["cvss"],
                "published": cve["published"],
                "exploitdb_entries": hits,
            })
    return matched


# ---------------------------------------------------------------------------
# Report generation
# ---------------------------------------------------------------------------

def generate_report(matched: list[dict], output_path: Path = None) -> str:
    """Generate a Markdown report of matched CVE–Exploit pairs."""
    lines = []
    lines.append("# VulnFeed Match Report\n")
    lines.append(f"_Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}_\n")
    lines.append(f"**Total matched CVEs:** {len(matched)}\n")

    if not matched:
        lines.append("\n_No matches found._\n")
    else:
        lines.append("| CVE ID | CVSS | Published | ExploitDB Entries |")
        lines.append("|--------|------|-----------|-------------------|")
        for m in matched:
            cve_id = m["cve_id"]
            cvss = f"{m['cvss']:.1f}" if m["cvss"] is not None else "N/A"
            published = m["published"][:10] if m["published"] else "N/A"
            count = len(m["exploitdb_entries"])
            lines.append(f"| {cve_id} | {cvss} | {published} | {count} |")

        lines.append("\n---\n## Detailed Matches\n")
        for m in matched:
            lines.append(f"### {m['cve_id']}\n")
            lines.append(f"- **CVSS:** {m['cvss'] or 'N/A'}")
            lines.append(f"- **Published:** {m['published'] or 'N/A'}")
            lines.append(f"- **Description:** {m['description']}\n")
            lines.append("**ExploitDB entries:**\n")
            for i, entry in enumerate(m["exploitdb_entries"], 1):
                eid = entry.get("id", entry.get("ID", "?"))
                title = entry.get("title", entry.get("Title", "?"))
                lines.append(f"{i}. EDB-ID: {eid} — {title}")
            lines.append("")

    report = "\n".join(lines)
    if output_path:
        output_path.write_text(report)
        print(green(f"Report written to {output_path}", bold=True))
    return report


# ---------------------------------------------------------------------------
# CLI commands
# ---------------------------------------------------------------------------

def cmd_fetch(args):
    """Fetch recent CVEs from NVD API."""
    limiter = RateLimiter(
        RATE_LIMIT_WITH_KEY if args.api_key else RATE_LIMIT_NO_KEY
    )
    cache_path = _cache_path()
    if _cache_hit(cache_path) and not args.force:
        age_seconds = time.time() - cache_path.stat().st_mtime
        print(yellow(f"Using cached data ({int(age_seconds)}s old)"))
        data = _read_cache(cache_path)
    else:
        url = _build_nvd_url(days_back=args.days)
        print(cyan(f"Fetching CVEs from NVD API (last {args.days} days)..."))
        try:
            data = _fetch_nvd(url, args.api_key, limiter)
            _write_cache(cache_path, data)
            print(green(f"Cached {len(data.get('vulnerabilities', []))} vulnerabilities"))
        except requests.RequestException as e:
            print(red(f"API request failed: {e}", bold=True))
            sys.exit(1)

    cves = _extract_cves(data)
    print(f"\n{green('Found', bold=True)} {len(cves)} CVEs:\n")
    for cve in cves:
        cvss = f" [{cve['cvss']:.1f}]" if cve["cvss"] is not None else ""
        print(f"  {cve['id']}{cvss} — {cve['description'][:120]}")
    return cves


def cmd_search(args):
    """Search for a specific CVE."""
    limiter = RateLimiter(
        RATE_LIMIT_WITH_KEY if args.api_key else RATE_LIMIT_NO_KEY
    )
    cve_id = args.cve.upper()
    if not re.match(r"CVE-\d{4}-\d{4,}", cve_id):
        print(red(f"Invalid CVE format: {cve_id}", bold=True))
        sys.exit(1)

    cache_path = _cache_path(cve_id)
    if _cache_hit(cache_path) and not args.force:
        print(yellow(f"Using cached data for {cve_id}"))
        data = _read_cache(cache_path)
    else:
        url = _build_nvd_url(cve_id=cve_id)
        print(cyan(f"Fetching {cve_id} from NVD API..."))
        try:
            data = _fetch_nvd(url, args.api_key, limiter)
            _write_cache(cache_path, data)
        except requests.RequestException as e:
            print(red(f"API request failed: {e}", bold=True))
            sys.exit(1)

    cves = _extract_cves(data)
    if not cves:
        print(yellow(f"No data found for {cve_id}"))
        return []

    cve = cves[0]
    cvss = f"{cve['cvss']:.1f}" if cve["cvss"] is not None else "N/A"
    print(f"\n{cyan(cve['id'], bold=True)}")
    print(f"  CVSS:      {cvss}")
    print(f"  Published: {cve['published']}")
    print(f"  Descr:     {cve['description'][:300]}")
    return cves


def cmd_match(args):
    """Cross-reference CVEs against ExploitDB."""
    cache_path = _cache_path()
    if not cache_path.exists():
        print(red("No cached CVEs found. Run 'vulnfeed.py fetch' first.", bold=True))
        sys.exit(1)
    data = _read_cache(cache_path)
    cves = _extract_cves(data)

    edb_path = Path(args.exploitdb) if args.exploitdb else DEFAULT_EXPLOITDB_PATH
    print(cyan(f"Cross-referencing {len(cves)} CVEs against {edb_path}..."))
    matched = match_cves_to_exploitdb(cves, edb_path)

    if matched:
        print(green(f"\n{len(matched)} CVEs matched to ExploitDB entries:\n", bold=True))
        for m in matched:
            print(f"  {m['cve_id']} → {len(m['exploitdb_entries'])} exploit(s)")
    else:
        print(yellow("\nNo matches found."))
    return matched


def cmd_report(args):
    """Generate a Markdown report from cached match results."""
    cache_path = _cache_path()
    if not cache_path.exists():
        print(red("No cached CVEs found. Run 'vulnfeed.py fetch' first.", bold=True))
        sys.exit(1)
    data = _read_cache(cache_path)
    cves = _extract_cves(data)

    edb_path = Path(args.exploitdb) if args.exploitdb else DEFAULT_EXPLOITDB_PATH
    matched = match_cves_to_exploitdb(cves, edb_path)

    output = Path(args.output) if args.output else Path("vulnfeed_report.md")
    generate_report(matched, output)
    return matched


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="vulnfeed",
        description="CVE-to-ExploitDB Mapper — query NVD and cross-reference with ExploitDB",
    )
    parser.add_argument(
        "--api-key", "-k",
        default=os.environ.get("NVD_API_KEY"),
        help="NVD API key (or set NVD_API_KEY env var)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    # fetch
    p_fetch = sub.add_parser("fetch", help="Fetch recent CVEs from NVD API")
    p_fetch.add_argument(
        "--days", type=int, default=7,
        help="Days to look back (default: 7)",
    )
    p_fetch.add_argument(
        "--force", action="store_true",
        help="Force re-fetch, bypassing cache",
    )

    # search
    p_search = sub.add_parser("search", help="Search for a specific CVE")
    p_search.add_argument(
        "--cve", required=True,
        help="CVE identifier (e.g., CVE-2024-12345)",
    )
    p_search.add_argument(
        "--force", action="store_true",
        help="Force re-fetch, bypassing cache",
    )

    # match
    p_match = sub.add_parser("match", help="Cross-reference CVEs against ExploitDB")
    p_match.add_argument(
        "--exploitdb", default=None,
        help="Path to ExploitDB CSV file (default: ./exploitdb.csv)",
    )

    # report
    p_report = sub.add_parser("report", help="Generate Markdown report")
    p_report.add_argument(
        "--exploitdb", default=None,
        help="Path to ExploitDB CSV file (default: ./exploitdb.csv)",
    )
    p_report.add_argument(
        "--output", "-o", default=None,
        help="Output path for the report (default: vulnfeed_report.md)",
    )

    args = parser.parse_args()

    if args.command == "fetch":
        cmd_fetch(args)
    elif args.command == "search":
        cmd_search(args)
    elif args.command == "match":
        cmd_match(args)
    elif args.command == "report":
        cmd_report(args)


if __name__ == "__main__":
    main()
