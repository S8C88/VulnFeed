# Engineering Report — VulnFeed

## Overview

VulnFeed is a data-processing pipeline that connects two public data sources: the NVD (National Vulnerability Database) API and ExploitDB. It fetches CVE metadata, caches it locally, cross-references against a local ExploitDB CSV, and produces a Markdown report of matched CVE-to-exploit pairs.

---

## Caching Strategy

### Why cache?

The NVD API is rate-limited (5 req/30s without a key, 50 req/30s with a key). Fetching the same data repeatedly on every run wastes quota and slows down the tool. A local disk cache avoids redundant network calls and makes offline workflows possible.

### Design

- **Location:** `~/.vulnfeed_cache/`
- **Granularity:** Two cache entry types:
  - `recent.json` — bulk fetch result for `vulnfeed.py fetch`
  - `CVE-YYYY-NNNNN.json` — individual CVE lookup for `vulnfeed.py search`
- **TTL:** 24 hours (86400 seconds), measured from file modification time.
- **Cache bust:** Pass `--force` to skip the cache and re-fetch from the API. The cache is always written after a successful API call, regardless of whether it was a cache hit or miss.

### Why file modification time?

`os.path.getmtime()` is cheap and available on all platforms. No database, no index, no dependency. For a single-user CLI tool this is the right trade-off.

---

## Matching Logic

### Input: ExploitDB CSV

ExploitDB publishes a CSV file with columns that vary by source. The most common column names for CVE references are `cve`, `cves`, `CVE`, or `CVE ID`. VulnFeed auto-detects the column by checking these known names; if none match, it falls back to any column containing the substring "cve".

### Index building

1. Parse the CSV into a list of dicts using `csv.DictReader`.
2. Iterate once over all entries. For each row, extract every `CVE-YYYY-NNNN+` pattern from the CVE column using a regex.
3. Build a `dict[str, list[dict]]` mapping each CVE ID → list of matching ExploitDB rows.

This approach is **O(n)** in the number of ExploitDB entries and **O(m)** in the number of CVEs being matched. The index is rebuilt every time `match` or `report` is called because the CSV file is the source of truth — there's no persistent index.

### Matching

Given a list of CVE objects (from the NVD API) and the ExploitDB index:

1. For each CVE, look up its ID in the index.
2. If found, record the CVE data plus all matching ExploitDB entries.
3. Return a list of matched dicts.

### Why not fuzzy matching?

CVE IDs are well-structured identifiers (`CVE-\d{4}-\d{4,}`). Exact string matching on the CVE column is sufficient. Fuzzy matching on descriptions would introduce false positives and add complexity without meaningful benefit for this use case.

---

## Rate Limiting

### NVD API limits

| Scenario | Limit |
|----------|-------|
| No API key | 5 requests per 30 seconds |
| With API key | 50 requests per 30 seconds |

### Implementation

A `RateLimiter` class implements a sliding-window algorithm:

1. Keep a list of request timestamps.
2. Before issuing a request, purge timestamps older than 30 seconds.
3. If the number of remaining timestamps >= max_requests, sleep until the oldest timestamp + 30 seconds.
4. Record the current timestamp after sleeping (or immediately if no wait needed).

### Key provision

The API key is read from the `NVD_API_KEY` environment variable or passed via `--api-key`. If present, the rate limit automatically switches from 5 → 50 req/30s. No key means conservative defaults.

### Why not exponential backoff?

Rate limiting here is pre-emptive, not reactive. The limits are known in advance, so we calculate wait times deterministically rather than retrying on 403s. If a 403 still occurs (e.g., key is invalid), `requests` will raise an exception that propagates to the user.

---

## CLI Design

Commands use `argparse` subparsers:

```
vulnfeed.py fetch [--days N] [--force]
vulnfeed.py search --cve CVE-XXXX-XXXXX [--force]
vulnfeed.py match [--exploitdb PATH]
vulnfeed.py report [--exploitdb PATH] [--output PATH]
```

Output is colorized when stdout is a TTY (uses ANSI escape codes). Colour is disabled automatically when piping to a file or another command.

---

## Limitations

- **No persistent ExploitDB index:** The CSV is re-parsed on every `match`/`report` call. For large CSV files (100K+ rows) this adds ~0.5–1s overhead, which is acceptable for a CLI tool.
- **No incremental sync:** Every `fetch` call re-downloads the full date range, even if only a few new CVEs exist. The NVD API doesn't support incremental sync natively.
- **Single-threaded:** Network requests are sequential. For bulk lookups of many individual CVEs this could be slow, but the primary use case is a single batch fetch.
