"""Tests for VulnFeed — fully mocked, no real API calls."""

import csv
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import MagicMock, mock_open, patch

import pytest

# Ensure the project root is on sys.path so vulnfeed can be imported
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vulnfeed import (
    _build_cve_exploit_index,
    _build_nvd_url,
    _cache_hit,
    _cache_path,
    _extract_cves,
    _parse_exploitdb_csv,
    CACHE_DIR,
    CACHE_TTL_SECONDS,
    DEFAULT_EXPLOITDB_PATH,
    match_cves_to_exploitdb,
    generate_report,
    RateLimiter,
    cmd_fetch,
    cmd_search,
    cmd_match,
    cmd_report,
    green,
    red,
    yellow,
    cyan,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def sample_nvd_response():
    """A minimal NVD API response with two CVEs."""
    return {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2024-12345",
                    "descriptions": [{"lang": "en", "value": "Test vuln one"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"cvssData": {"baseScore": 7.5}}
                        ]
                    },
                    "published": "2024-01-15T10:00:00.000",
                }
            },
            {
                "cve": {
                    "id": "CVE-2024-67890",
                    "descriptions": [
                        {"lang": "en", "value": "Test vuln two"},
                        {"lang": "fr", "value": "Test vuln deux"},
                    ],
                    "metrics": {
                        "cvssMetricV2": [
                            {"cvssData": {"baseScore": 5.0}}
                        ]
                    },
                    "published": "2024-02-20T12:00:00.000",
                }
            },
        ]
    }


@pytest.fixture
def sample_exploitdb_csv():
    """A CSV in memory matching the ExploitDB format."""
    header = ["id", "title", "type", "platform", "cve"]
    rows = [
        ["1001", "Exploit for CVE-2024-12345", "web", "php", "CVE-2024-12345"],
        ["1002", "Another exploit for CVE-2024-12345", "dos", "linux", "CVE-2024-12345"],
        ["1003", "Exploit for CVE-2024-67890", "remote", "windows", "CVE-2024-67890"],
        ["1004", "Unrelated exploit", "local", "linux", ""],
    ]
    return header, rows


@pytest.fixture
def exploitdb_csv_path(sample_exploitdb_csv):
    """Write sample ExploitDB CSV to a temp file."""
    header, rows = sample_exploitdb_csv
    tmp = tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False)
    writer = csv.writer(tmp)
    writer.writerow(header)
    writer.writerows(rows)
    tmp.close()
    yield Path(tmp.name)
    os.unlink(tmp.name)


@pytest.fixture
def cached_recent_json(sample_nvd_response):
    """Write sample NVD response to cache file."""
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / "recent.json"
    with open(path, "w") as f:
        json.dump(sample_nvd_response, f)
    yield path
    if path.exists():
        path.unlink()


# ---------------------------------------------------------------------------
# Tests: _build_nvd_url
# ---------------------------------------------------------------------------


class TestBuildNvdUrl:
    def test_with_cve_id(self):
        url = _build_nvd_url(cve_id="CVE-2024-12345")
        assert "cveId=CVE-2024-12345" in url

    def test_with_date_range(self):
        url = _build_nvd_url(days_back=7)
        assert "pubStartDate" in url
        assert "pubEndDate" in url

    def test_default_days_back(self):
        url = _build_nvd_url()
        assert "pubStartDate" in url


# ---------------------------------------------------------------------------
# Tests: _extract_cves
# ---------------------------------------------------------------------------


class TestExtractCves:
    def test_extracts_ids(self, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        assert len(cves) == 2
        assert cves[0]["id"] == "CVE-2024-12345"

    def test_extracts_english_description(self, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        assert cves[1]["description"] == "Test vuln two"

    def test_extracts_cvss_v31(self, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        assert cves[0]["cvss"] == 7.5

    def test_extracts_cvss_v2(self, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        assert cves[1]["cvss"] == 5.0

    def test_handles_empty_vulnerabilities(self):
        cves = _extract_cves({"vulnerabilities": []})
        assert cves == []

    def test_handles_missing_metrics(self):
        data = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-00001",
                        "descriptions": [],
                        "published": "2024-01-01",
                    }
                }
            ]
        }
        cves = _extract_cves(data)
        assert cves[0]["cvss"] is None
        assert cves[0]["description"] == ""


# ---------------------------------------------------------------------------
# Tests: _cache_hit
# ---------------------------------------------------------------------------


class TestCacheHit:
    def test_missing_file(self):
        assert not _cache_hit(Path("/nonexistent/file.json"))

    def test_fresh_file(self, cached_recent_json):
        assert _cache_hit(cached_recent_json)

    def test_expired_file(self, cached_recent_json):
        # Fake an old file by modifying mtime
        old = time.time() - (CACHE_TTL_SECONDS + 3600)
        os.utime(cached_recent_json, (old, old))
        assert not _cache_hit(cached_recent_json)


# ---------------------------------------------------------------------------
# Tests: _cache_path
# ---------------------------------------------------------------------------


class TestCachePath:
    def test_recent_path(self):
        p = _cache_path()
        assert p.name == "recent.json"
        assert p.parent == CACHE_DIR

    def test_cve_path(self):
        p = _cache_path("CVE-2024-12345")
        assert "2024_12345" in p.name
        assert p.parent == CACHE_DIR


# ---------------------------------------------------------------------------
# Tests: _parse_exploitdb_csv
# ---------------------------------------------------------------------------


class TestParseExploitdbCsv:
    def test_parses_rows(self, exploitdb_csv_path):
        entries = _parse_exploitdb_csv(exploitdb_csv_path)
        assert len(entries) == 4

    def test_dict_keys(self, exploitdb_csv_path):
        entries = _parse_exploitdb_csv(exploitdb_csv_path)
        assert "id" in entries[0]
        assert "cve" in entries[0]

    def test_empty_path_raises(self):
        with pytest.raises(FileNotFoundError):
            _parse_exploitdb_csv(Path("/nonexistent/file.csv"))


# ---------------------------------------------------------------------------
# Tests: _build_cve_exploit_index
# ---------------------------------------------------------------------------


class TestBuildCveExploitIndex:
    def test_builds_correct_index(self, exploitdb_csv_path):
        entries = _parse_exploitdb_csv(exploitdb_csv_path)
        index = _build_cve_exploit_index(entries)
        assert len(index["CVE-2024-12345"]) == 2
        assert len(index["CVE-2024-67890"]) == 1

    def test_ignores_empty_cve(self, exploitdb_csv_path):
        entries = _parse_exploitdb_csv(exploitdb_csv_path)
        index = _build_cve_exploit_index(entries)
        # "Unrelated exploit" has empty CVE — should not appear
        all_hits = sum(len(v) for v in index.values())
        assert all_hits == 3

    def test_cve_col_auto_detect(self):
        """Fallback to column with 'cve' substring."""
        rows = [
            {"id": "1", "CVE_ID": "CVE-2024-11111", "title": "x"},
            {"id": "2", "CVE_ID": "", "title": "y"},
        ]
        index = _build_cve_exploit_index(rows)
        assert "CVE-2024-11111" in index


# ---------------------------------------------------------------------------
# Tests: match_cves_to_exploitdb
# ---------------------------------------------------------------------------


class TestMatchCvesToExploitdb:
    def test_matches_correctly(self, exploitdb_csv_path, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        matched = match_cves_to_exploitdb(cves, exploitdb_csv_path)
        assert len(matched) == 2

    def test_match_keys(self, exploitdb_csv_path, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        matched = match_cves_to_exploitdb(cves, exploitdb_csv_path)
        m = matched[0]
        assert "cve_id" in m
        assert "exploitdb_entries" in m
        assert len(m["exploitdb_entries"]) > 0

    def test_no_match_returns_empty(self, exploitdb_csv_path):
        cves = [{"id": "CVE-2024-99999", "description": "", "cvss": None, "published": ""}]
        matched = match_cves_to_exploitdb(cves, exploitdb_csv_path)
        assert matched == []

    def test_missing_csv_returns_empty(self, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        matched = match_cves_to_exploitdb(cves, Path("/nonexistent/file.csv"))
        assert matched == []


# ---------------------------------------------------------------------------
# Tests: generate_report
# ---------------------------------------------------------------------------


class TestGenerateReport:
    def test_report_contains_header(self, exploitdb_csv_path, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        matched = match_cves_to_exploitdb(cves, exploitdb_csv_path)
        report = generate_report(matched)
        assert "# VulnFeed Match Report" in report
        assert "CVE-2024-12345" in report

    def test_report_no_matches(self):
        report = generate_report([])
        assert "_No matches found._" in report

    def test_report_has_total_count(self, exploitdb_csv_path, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        matched = match_cves_to_exploitdb(cves, exploitdb_csv_path)
        report = generate_report(matched)
        assert "**Total matched CVEs:** 2" in report

    def test_report_writes_to_file(self, exploitdb_csv_path, sample_nvd_response):
        cves = _extract_cves(sample_nvd_response)
        matched = match_cves_to_exploitdb(cves, exploitdb_csv_path)
        tmp = Path(tempfile.mktemp(suffix=".md"))
        try:
            generate_report(matched, output_path=tmp)
            assert tmp.exists()
            content = tmp.read_text()
            assert "CVE-2024-12345" in content
        finally:
            if tmp.exists():
                tmp.unlink()


# ---------------------------------------------------------------------------
# Tests: RateLimiter
# ---------------------------------------------------------------------------


class TestRateLimiter:
    def test_allows_requests_under_limit(self):
        limiter = RateLimiter(max_requests=5, window=30)
        for _ in range(5):
            limiter.wait()
        # Should not have slept; check that timestamps are recorded
        assert len(limiter.timestamps) == 5

    def test_purges_old_timestamps(self):
        limiter = RateLimiter(max_requests=5, window=0.01)
        limiter.timestamps = [time.time() - 60] * 5  # all expired
        limiter.wait()  # Should purge old ones and allow the request
        assert len(limiter.timestamps) == 1


# ---------------------------------------------------------------------------
# Tests: CLI commands (mocked)
# ---------------------------------------------------------------------------


class MockArgs:
    """Simple mock for argparse.Namespace"""
    def __init__(self, **kwargs):
        for k, v in kwargs.items():
            setattr(self, k, v)


class TestCmdFetch:
    @patch("vulnfeed.requests.get")
    def test_fetch_caches_response(self, mock_get, sample_nvd_response):
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: sample_nvd_response,
            raise_for_status=lambda: None,
        )
        args = MockArgs(api_key=None, days=7, force=True)
        cves = cmd_fetch(args)
        assert len(cves) == 2
        cache_path = CACHE_DIR / "recent.json"
        assert cache_path.exists()
        cache_path.unlink(missing_ok=True)

    @patch("vulnfeed.requests.get")
    def test_fetch_with_api_key(self, mock_get, sample_nvd_response):
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: sample_nvd_response,
            raise_for_status=lambda: None,
        )
        args = MockArgs(api_key="test-key-123", days=7, force=True)
        cves = cmd_fetch(args)
        assert len(cves) == 2
        # Verify API key was passed in headers
        call_kwargs = mock_get.call_args[1]
        assert call_kwargs["headers"].get("apiKey") == "test-key-123"


class TestCmdSearch:
    @patch("vulnfeed.requests.get")
    def test_search_valid_cve(self, mock_get, sample_nvd_response):
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: sample_nvd_response,
            raise_for_status=lambda: None,
        )
        args = MockArgs(cve="CVE-2024-12345", api_key=None, force=True)
        cves = cmd_search(args)
        assert len(cves) >= 1

    @patch("vulnfeed.requests.get")
    def test_search_normalises_cve_id(self, mock_get, sample_nvd_response):
        mock_get.return_value = MagicMock(
            status_code=200,
            json=lambda: sample_nvd_response,
            raise_for_status=lambda: None,
        )
        args = MockArgs(cve="cve-2024-12345", api_key=None, force=True)
        cves = cmd_search(args)
        assert len(cves) >= 1


class TestCmdMatch:
    def test_match_no_cache(self, exploitdb_csv_path):
        """Should exit when no cached CVEs exist."""
        # Ensure no cache file
        cache_path = CACHE_DIR / "recent.json"
        cache_path.unlink(missing_ok=True)
        args = MockArgs(exploitdb=str(exploitdb_csv_path))
        with pytest.raises(SystemExit):
            cmd_match(args)

    def test_match_with_cache(self, cached_recent_json, exploitdb_csv_path):
        args = MockArgs(exploitdb=str(exploitdb_csv_path))
        matched = cmd_match(args)
        assert len(matched) == 2


class TestCmdReport:
    def test_report_no_cache(self):
        cache_path = CACHE_DIR / "recent.json"
        cache_path.unlink(missing_ok=True)
        args = MockArgs(exploitdb=None, output=None)
        with pytest.raises(SystemExit):
            cmd_report(args)

    def test_report_with_cache(self, cached_recent_json, exploitdb_csv_path):
        tmp_out = Path(tempfile.mktemp(suffix=".md"))
        try:
            args = MockArgs(exploitdb=str(exploitdb_csv_path), output=str(tmp_out))
            matched = cmd_report(args)
            assert len(matched) == 2
        finally:
            tmp_out.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# Tests: Color helpers
# ---------------------------------------------------------------------------


class TestColors:
    @patch("sys.stdout.isatty", return_value=True)
    def test_red(self, mock_isatty):
        result = red("hello")
        assert "\033[91m" in result

    @patch("sys.stdout.isatty", return_value=True)
    def test_green(self, mock_isatty):
        result = green("hello")
        assert "\033[92m" in result

    @patch("sys.stdout.isatty", return_value=True)
    def test_yellow(self, mock_isatty):
        result = yellow("hello")
        assert "\033[93m" in result

    @patch("sys.stdout.isatty", return_value=True)
    def test_cyan(self, mock_isatty):
        result = cyan("hello")
        assert "\033[96m" in result

    @patch("sys.stdout.isatty", return_value=False)
    def test_no_color_when_piped(self, mock_isatty):
        assert red("hello") == "hello"
