"""Tests for downloading and parsing the KEV and EPSS feeds."""

# Standard Libraries
import gzip
import json
import threading
import time
import tracemalloc
from datetime import date, datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock
from urllib.parse import urlsplit

# Django Imports
from django.test import SimpleTestCase

# 3rd Party Libraries
import requests
from requests.adapters import HTTPAdapter

# Ghostwriter Libraries
from ghostwriter.vulnintel import feeds
from ghostwriter.vulnintel.feeds import FeedError, display_url, download, gunzip, parse_epss, parse_epss_api, parse_kev
from ghostwriter.vulnintel.tests.fixtures import epss_api_document, epss_document, kev_document, kev_entry


@mock.patch.object(feeds, "MIN_KEV_ENTRIES", 2)
class ParseKevTests(SimpleTestCase):
    def test_parses_entries(self):
        catalog = parse_kev(
            kev_document(
                [
                    kev_entry("CVE-2021-44228", knownRansomwareCampaignUse="Known"),
                    kev_entry("cve-2014-0160", dueDate=""),
                ]
            )
        )
        self.assertEqual(catalog.version, "2026.11.20")
        self.assertEqual(catalog.released_at, datetime(2026, 11, 20, 17, 48, 39, 151600, tzinfo=timezone.utc))
        self.assertEqual([entry["cve_id"] for entry in catalog.entries], ["CVE-2021-44228", "CVE-2014-0160"])
        log4shell, heartbleed = catalog.entries
        self.assertTrue(log4shell["known_ransomware"])
        self.assertFalse(heartbleed["known_ransomware"])
        self.assertEqual(log4shell["date_added"], date(2026, 11, 1))
        self.assertEqual(log4shell["due_date"], date(2026, 11, 22))
        self.assertIsNone(heartbleed["due_date"])
        self.assertEqual(log4shell["cwes"], ["CWE-502"])
        self.assertEqual(log4shell["vendor"], "Example Vendor")

    def test_skips_malformed_and_duplicate_entries(self):
        catalog = parse_kev(
            kev_document(
                [
                    kev_entry("CVE-2021-44228"),
                    kev_entry("CVE-2021-44228"),
                    kev_entry("Log4Shell"),
                    "not an object",
                    kev_entry("CVE-2014-0160", cwes="CWE-119"),
                ]
            )
        )
        self.assertEqual(len(catalog.entries), 2)
        self.assertEqual(catalog.skipped, 3)
        self.assertEqual(catalog.entries[1]["cwes"], [])

    def test_rejects_truncated_catalog(self):
        with self.assertRaisesMessage(FeedError, "probably truncated"):
            parse_kev(kev_document([kev_entry("CVE-2021-44228")]))

    def test_rejects_other_documents(self):
        for data in (b"<html>maintenance</html>", b'{"vulnerabilities": "none"}', b"[]"):
            with self.assertRaises(FeedError):
                parse_kev(data)

    def test_release_dates_with_any_fraction_length(self):
        for released, microsecond in (
            ("2026-11-20T17:48:39.1516Z", 151600),
            ("2026-11-20T17:48:39.1Z", 100000),
            ("2026-11-20T17:48:39.12345678Z", 123456),
            ("2026-11-20T17:48:39Z", 0),
        ):
            catalog = parse_kev(
                kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")], released=released)
            )
            self.assertEqual(catalog.released_at, datetime(2026, 11, 20, 17, 48, 39, microsecond, tzinfo=timezone.utc))

    def test_skips_overlong_ids_and_strips_nul_characters(self):
        catalog = parse_kev(
            kev_document(
                [
                    kev_entry("CVE-2021-44228", vendorProject="Apa\x00che", notes="a\x00b"),
                    kev_entry("CVE-2014-0160"),
                    kev_entry("CVE-2021-" + "9" * 40),
                    kev_entry("CVE-２０２１-４４２２８"),
                ]
            )
        )
        self.assertEqual([entry["cve_id"] for entry in catalog.entries], ["CVE-2021-44228", "CVE-2014-0160"])
        self.assertEqual(catalog.skipped, 2)
        self.assertEqual(catalog.entries[0]["vendor"], "Apache")
        self.assertEqual(catalog.entries[0]["notes"], "ab")

    def test_deeply_nested_json_is_a_feed_error(self):
        with self.assertRaisesMessage(FeedError, "not valid JSON"):
            parse_kev(b"[" * 200000)

    def test_tolerates_missing_release_date(self):
        catalog = parse_kev(
            kev_document([kev_entry("CVE-2021-44228"), kev_entry("CVE-2014-0160")], released="not a date")
        )
        self.assertIsNone(catalog.released_at)


@mock.patch.object(feeds, "MIN_EPSS_ROWS", 3)
class ParseEpssTests(SimpleTestCase):
    rows = [
        ("CVE-1999-0001", "0.04753", "0.92097"),
        ("CVE-2014-0160", "0.99999", "0.99997"),
        ("CVE-2021-44228", "0.999990000", "1.000000000"),
    ]

    def test_parses_gzipped_file(self):
        scores = parse_epss(epss_document(self.rows))
        self.assertEqual(scores.model_version, "v2026.06.15")
        self.assertEqual(scores.score_date, date(2026, 11, 22))
        self.assertEqual(scores.total_rows, 3)
        self.assertEqual(scores.scores["CVE-2021-44228"], (0.99999, 1.0))

    def test_parses_plain_file(self):
        self.assertEqual(len(parse_epss(epss_document(self.rows, compress=False)).scores), 3)

    def test_keeps_only_wanted_cves_but_counts_every_row(self):
        scores = parse_epss(epss_document(self.rows), wanted={"CVE-2014-0160", "CVE-2099-0001"})
        self.assertEqual(list(scores.scores), ["CVE-2014-0160"])
        self.assertEqual(scores.total_rows, 3)

    def test_ignores_rows_with_bad_scores(self):
        rows = self.rows + [("CVE-2020-0001", "1.5", "0.5"), ("CVE-2020-0002", "NaN", "0.5"), ("bad", "0.1", "0.1")]
        scores = parse_epss(epss_document(rows))
        self.assertNotIn("CVE-2020-0001", scores.scores)
        self.assertNotIn("CVE-2020-0002", scores.scores)
        self.assertEqual(scores.total_rows, 6)

    def test_rejects_truncated_file(self):
        with self.assertRaisesMessage(FeedError, "probably truncated"):
            parse_epss(epss_document(self.rows[:2]))

    def test_rejects_missing_header_lines(self):
        with self.assertRaisesMessage(FeedError, "model version and score date"):
            parse_epss(b"cve,epss,percentile\nCVE-2021-44228,0.9,0.9\n")
        with self.assertRaisesMessage(FeedError, "columns"):
            parse_epss(b"#model_version:v1,score_date:2026-11-22T00:00:00Z\ncve,score\n")

    def test_rejects_corrupt_gzip(self):
        with self.assertRaises(FeedError):
            parse_epss(epss_document(self.rows)[:40])

    def test_limits_decompressed_size(self):
        rows = [(f"CVE-2020-{n:05d}", "0.1", "0.5") for n in range(5000)]
        with self.assertRaisesMessage(FeedError, "larger than"):
            parse_epss(epss_document(rows), max_bytes=1024 * 1024 // 16)
        with self.assertRaisesMessage(FeedError, "larger than"):
            parse_epss(epss_document(rows, compress=False), max_bytes=1024 * 1024 // 16)

    def test_a_file_with_no_line_breaks_cannot_pass_the_size_limit(self):
        # 200 MB of one repeated byte compresses to about 200 KB and is a single "line"
        bomb = gzip.compress(b"#" * (200 * 1024 * 1024), compresslevel=1)
        self.assertLess(len(bomb), 2 * 1024 * 1024)
        tracemalloc.start()
        try:
            with self.assertRaisesMessage(FeedError, "larger than the 1 MB limit"):
                parse_epss(bomb, max_bytes=1024 * 1024)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 16 * 1024 * 1024, "the whole file was decompressed before the limit applied")

    def test_gunzip_stops_at_the_limit(self):
        data = gzip.compress(b"x" * 4096)
        self.assertEqual(gunzip(data, 4096, "file"), b"x" * 4096)
        with self.assertRaisesMessage(FeedError, "larger than"):
            gunzip(data, 4095, "file")
        with self.assertRaisesMessage(FeedError, "could not be decompressed"):
            gunzip(data[:-8], 8192, "file")

    def test_impossible_score_date_is_a_feed_error(self):
        with self.assertRaisesMessage(FeedError, "impossible score date"):
            parse_epss(b"#model_version:v1,score_date:2026-13-45T00:00:00Z\ncve,epss,percentile\n")

    def test_oversized_field_is_a_feed_error(self):
        data = b"#model_version:v1,score_date:2026-11-22T00:00:00Z\ncve,epss,percentile\n" + b"x" * 200000 + b",1,1\n"
        with self.assertRaisesMessage(FeedError, "not valid CSV"):
            parse_epss(data)

    def test_ignores_overlong_and_non_ascii_ids(self):
        rows = self.rows + [("CVE-2021-" + "9" * 40, "0.1", "0.1"), ("CVE-２０２１-４４２２８", "0.1", "0.1")]
        scores = parse_epss(epss_document(rows))
        self.assertEqual(scores.total_rows, len(rows))
        self.assertEqual(set(scores.scores), {cve_id for cve_id, _, _ in self.rows})


class ParseEpssApiTests(SimpleTestCase):
    def test_parses_scores(self):
        scores = parse_epss_api(
            epss_api_document(
                [
                    ("CVE-2021-44228", "0.999990000", "1.000000000", "2026-11-22"),
                    ("CVE-2014-0160", "bad", "0.9", "2026-11-22"),
                ]
            )
        )
        self.assertEqual(scores, {"CVE-2021-44228": (0.99999, 1.0, date(2026, 11, 22))})

    def test_keeps_only_the_ids_asked_for(self):
        answer = epss_api_document(
            [("CVE-2021-44228", "0.9", "0.9", "2026-11-22"), ("CVE-1999-0001", "0.5", "0.5", "2026-11-22")]
        )
        self.assertEqual(set(parse_epss_api(answer)), {"CVE-2021-44228", "CVE-1999-0001"})
        self.assertEqual(set(parse_epss_api(answer, wanted={"CVE-2021-44228"})), {"CVE-2021-44228"})

    def test_rejects_errors(self):
        for data in (epss_api_document([], status="ERROR"), b"not json", b"[" * 200000):
            with self.assertRaises(FeedError):
                parse_epss_api(data)
        self.assertEqual(parse_epss_api(json.dumps({"status": "OK", "data": {"cve": "x"}}).encode()), {})


class FeedHandler(BaseHTTPRequestHandler):
    """Serves the canned answers in ``server.routes`` and records each request."""

    protocol_version = "HTTP/1.1"

    def do_GET(self):  # noqa: N802
        self.server.requests.append((self.path, dict(self.headers)))
        status, headers, body = self.server.routes.get(urlsplit(self.path).path, (404, {}, b"not found"))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if callable(body):
            # A body sent piece by piece, with no length: the connection closes at the end
            self.send_header("Connection", "close")
            self.end_headers()
            try:
                for piece in body():
                    self.wfile.write(piece)
                    self.wfile.flush()
            except OSError:
                pass  # the client gave up, as the test expects
            self.close_connection = True
            return
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class ToLocalServer(HTTPAdapter):
    """Sends every request to the local test server, whatever HTTPS host the code asked for."""

    def __init__(self, port):
        super().__init__()
        self.port = port

    def send(self, request, **kwargs):
        parts = urlsplit(request.url)
        request.url = f"http://127.0.0.1:{self.port}{parts.path}" + (f"?{parts.query}" if parts.query else "")
        return super().send(request, **kwargs)


class DownloadTests(SimpleTestCase):
    """``download`` against a real HTTP server, so redirects, streaming and encodings are the real thing."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FeedHandler)
        cls.server.daemon_threads = True
        cls.server.routes = {}
        cls.server.requests = []
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        super().tearDownClass()

    def setUp(self):
        self.server.requests.clear()
        self.server.routes.clear()
        self.server.routes.update(
            {
                "/feed": (200, {}, b"payload"),
                "/big": (200, {}, b"x" * 4096),
                "/big-unannounced": (200, {}, lambda: [b"x" * 1024] * 8),
                "/error": (503, {}, b"down"),
                "/moved": (302, {"Location": "/feed"}, b""),
                "/moved-elsewhere": (301, {"Location": "https://cdn.example.net/feed"}, b""),
                "/moved-to-http": (302, {"Location": "http://feed.example.com/feed"}, b""),
                "/loop": (302, {"Location": "/loop"}, b""),
                "/gzip": (200, {"Content-Encoding": "gzip"}, gzip.compress(b"payload")),
                "/gzip-bomb": (200, {"Content-Encoding": "gzip"}, gzip.compress(b"0" * (8 * 1024 * 1024))),
                "/brotli": (200, {"Content-Encoding": "br"}, b"payload"),
            }
        )

        real_session = requests.Session

        def session():
            local = real_session()
            local.trust_env = False
            local.mount("https://", ToLocalServer(self.server.server_address[1]))
            return local

        patcher = mock.patch.object(feeds.requests, "Session", session)
        patcher.start()
        self.addCleanup(patcher.stop)

    def paths(self):
        return [path for path, _ in self.server.requests]

    def test_returns_the_body(self):
        self.assertEqual(download("https://feed.example.com/feed", 30, 1024), b"payload")
        _, headers = self.server.requests[0]
        self.assertEqual(headers["Accept-Encoding"], "identity")
        self.assertIn("Ghostwriter", headers["User-Agent"])

    def test_verifies_tls_and_honours_the_environment(self):
        with mock.patch.object(feeds.requests, "Session") as session_class:
            session = session_class.return_value.__enter__.return_value
            session.get.side_effect = requests.ConnectionError("unreachable")
            with self.assertRaises(FeedError):
                download("https://feed.example.com/feed", 30, 1024)
        _, kwargs = session.get.call_args
        self.assertEqual(kwargs["timeout"], 30)
        self.assertTrue(kwargs["stream"])
        self.assertFalse(kwargs["allow_redirects"])
        self.assertNotIn("verify", kwargs)
        self.assertNotIn("proxies", kwargs)

    def test_refuses_large_downloads(self):
        with self.assertRaisesMessage(FeedError, "larger than"):
            download("https://feed.example.com/big", 30, 1024)
        with self.assertRaisesMessage(FeedError, "larger than"):
            download("https://feed.example.com/big-unannounced", 30, 2048)

    def test_follows_https_redirects(self):
        self.assertEqual(download("https://feed.example.com/moved", 30, 1024), b"payload")
        self.assertEqual(download("https://feed.example.com/moved-elsewhere", 30, 1024), b"payload")
        self.assertEqual(self.paths(), ["/moved", "/feed", "/moved-elsewhere", "/feed"])

    def test_never_follows_a_redirect_to_plain_http(self):
        with self.assertRaisesMessage(FeedError, "non-HTTPS"):
            download("https://feed.example.com/moved-to-http", 30, 1024)
        # The plain-HTTP address was never requested
        self.assertEqual(self.paths(), ["/moved-to-http"])
        with self.assertRaisesMessage(FeedError, "non-HTTPS"):
            download("http://feed.example.com/feed", 30, 1024)
        self.assertEqual(self.paths(), ["/moved-to-http"])

    def test_gives_up_on_redirect_loops(self):
        with self.assertRaisesMessage(FeedError, "redirected more than"):
            download("https://feed.example.com/loop", 30, 1024)
        self.assertEqual(len(self.paths()), feeds.MAX_REDIRECTS + 1)

    def test_transport_compression_stays_under_the_limit(self):
        self.assertEqual(download("https://feed.example.com/gzip", 30, 1024), b"payload")
        with self.assertRaisesMessage(FeedError, "larger than"):
            download("https://feed.example.com/gzip-bomb", 30, 1024 * 1024)
        with self.assertRaisesMessage(FeedError, "unsupported encoding"):
            download("https://feed.example.com/brotli", 30, 1024)

    @mock.patch.object(feeds, "DOWNLOAD_TIMEOUT_FACTOR", 1)
    def test_a_trickling_server_cannot_hold_the_download_open(self):
        def trickle():
            for _ in range(100):
                time.sleep(0.2)
                yield b"x"

        self.server.routes["/slow"] = (200, {}, trickle)
        started = time.monotonic()
        with self.assertRaisesMessage(FeedError, "did not finish downloading in 1 seconds"):
            download("https://feed.example.com/slow", 1, 1024)
        self.assertLess(time.monotonic() - started, 5)

    def test_wraps_request_errors(self):
        with self.assertRaisesMessage(FeedError, "HTTP 503"):
            download("https://feed.example.com/error", 30, 1024)
        with mock.patch.object(feeds.requests, "Session") as session_class:
            session_class.return_value.__enter__.return_value.get.side_effect = requests.ConnectionError("unreachable")
            with self.assertRaisesMessage(
                FeedError, "Could not download https://feed.example.com/feed: ConnectionError"
            ):
                download("https://feed.example.com/feed", 30, 1024)

    def test_messages_leave_out_credentials_and_query_strings(self):
        url = "https://user:hunter2@feed.example.com/error?token=s3cret"
        self.assertEqual(display_url(url), "https://feed.example.com/error")
        self.assertEqual(display_url("https://feed.example.com:8443/a/b#c"), "https://feed.example.com:8443/a/b")
        for path in ("/error", "/big", "/loop", "/moved-to-http"):
            with self.assertRaises(FeedError) as caught:
                download(f"https://user:hunter2@feed.example.com{path}?token=s3cret", 30, 1024)
            self.assertNotIn("hunter2", str(caught.exception))
            self.assertNotIn("s3cret", str(caught.exception))
