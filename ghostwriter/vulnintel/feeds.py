"""Download and parse the CISA KEV catalog and FIRST EPSS scores."""

# Standard Libraries
import csv
import gzip
import io
import json
import re
import time
import zlib
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from urllib.parse import urljoin, urlsplit, urlunsplit

# 3rd Party Libraries
import requests
import urllib3

# Ghostwriter Libraries
from ghostwriter.reporting.validators import CVE_ID_PATTERN

# A real catalog has well over a thousand entries and a real scores file has hundreds of thousands
# of rows, so anything much smaller is a truncated download or a changed format, not real data.
MIN_KEV_ENTRIES = 1000
MIN_EPSS_ROWS = 100000

GZIP_MAGIC = b"\x1f\x8b"
READ_CHUNK = 65536
# A download may follow this many redirects, each of which must stay on HTTPS
MAX_REDIRECTS = 5
# The request timeout bounds each connection attempt and each read; a whole download gets this many times it
DOWNLOAD_TIMEOUT_FACTOR = 5
USER_AGENT = "Ghostwriter vulnerability intelligence (+https://github.com/benheise/Ghostwriter)"
EPSS_HEADER = re.compile(r"model_version:(?P<model>[^,\s]+).*?score_date:(?P<date>[0-9]{4}-[0-9]{2}-[0-9]{2})")


class FeedError(Exception):
    """A feed could not be downloaded or did not look like real data."""


@dataclass
class KevCatalog:
    version: str
    released_at: datetime | None
    entries: list[dict] = field(default_factory=list)
    skipped: int = 0


@dataclass
class EpssScores:
    model_version: str
    score_date: date
    total_rows: int
    scores: dict[str, tuple[float, float]] = field(default_factory=dict)


def display_url(url):
    """Return ``url`` without credentials, query string, or fragment, for messages, logs, and task results."""
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        if parts.port:
            host = f"{host}:{parts.port}"
        return urlunsplit((parts.scheme, host, parts.path, "", ""))
    except ValueError:
        return "the feed address"


def _megabytes(max_bytes):
    return max(max_bytes // (1024 * 1024), 1)


def _read_capped(stream, max_bytes, too_large):
    """Read ``stream`` in chunks and raise ``FeedError(too_large)`` as soon as it passes ``max_bytes``."""
    body = bytearray()
    while True:
        chunk = stream.read(READ_CHUNK)
        if not chunk:
            return bytes(body)
        body.extend(chunk)
        if max_bytes and len(body) > max_bytes:
            raise FeedError(too_large)


def gunzip(data, max_bytes, name):
    """
    Decompress gzip ``data`` without ever holding more than ``max_bytes`` (plus one chunk) of output,
    whatever the data claims to expand to. Raises ``FeedError`` if it is larger or damaged.
    """
    too_large = f"The decompressed {name} is larger than the {_megabytes(max_bytes or 0)} MB limit"
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as stream:
            return _read_capped(stream, max_bytes, too_large)
    except (OSError, EOFError, zlib.error) as exception:
        raise FeedError(f"The {name} could not be decompressed: {exception}") from exception


def download(url, timeout, max_bytes):
    """
    Return the body of ``url`` as bytes.

    TLS certificates are verified and the proxy settings in the environment are honoured. ``timeout``
    bounds each connection attempt and each read, and the whole download is abandoned after
    ``DOWNLOAD_TIMEOUT_FACTOR`` times as long. Redirects are followed one at a time and only to HTTPS
    addresses. Raises ``FeedError`` if the request fails, a redirect leaves HTTPS, or the body is larger
    than ``max_bytes`` (as sent, and again once any transport compression is undone). Messages name the
    address without its credentials or query string.
    """
    shown = display_url(url)
    too_large = f"{shown} is larger than the {_megabytes(max_bytes)} MB limit"
    deadline = time.monotonic() + max(timeout, 1) * DOWNLOAD_TIMEOUT_FACTOR
    # Ask for the file as it is: transport compression would let a small answer expand without limit
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    current = url
    try:
        with requests.Session() as session:
            for _ in range(MAX_REDIRECTS + 1):
                if not current.lower().startswith("https://"):
                    raise FeedError(f"{shown} redirected to a non-HTTPS address")
                response = session.get(current, timeout=timeout, stream=True, headers=headers, allow_redirects=False)
                with response:
                    if response.is_redirect or response.is_permanent_redirect:
                        current = urljoin(current, response.headers.get("Location", ""))
                        continue
                    response.raise_for_status()
                    declared = response.headers.get("Content-Length")
                    if declared and declared.isdigit() and int(declared) > max_bytes:
                        raise FeedError(too_large)
                    body = bytearray()
                    while True:
                        # The raw stream, so what counts against the limit is what the server sent.
                        # read1 returns after one read from the network, so a server that trickles
                        # data cannot keep this loop away from the deadline check.
                        chunk = response.raw.read1(READ_CHUNK, decode_content=False)
                        if not chunk:
                            break
                        body.extend(chunk)
                        if len(body) > max_bytes:
                            raise FeedError(too_large)
                        if time.monotonic() > deadline:
                            raise FeedError(
                                f"{shown} did not finish downloading in "
                                f"{max(timeout, 1) * DOWNLOAD_TIMEOUT_FACTOR} seconds"
                            )
                    encoding = response.headers.get("Content-Encoding", "").strip().lower()
                    if encoding in ("gzip", "x-gzip"):
                        # The server compressed the answer anyway; undo it under the same limit
                        return gunzip(bytes(body), max_bytes, f"answer from {shown}")
                    if encoding not in ("", "identity"):
                        raise FeedError(f"{shown} answered with an unsupported encoding ({encoding[:32]})")
                    return bytes(body)
            raise FeedError(f"{shown} redirected more than {MAX_REDIRECTS} times")
    except requests.HTTPError as exception:
        status = getattr(exception.response, "status_code", None)
        raise FeedError(f"Could not download {shown}: HTTP {status or 'error'}") from exception
    except (requests.RequestException, urllib3.exceptions.HTTPError, OSError) as exception:
        # The libraries' own messages repeat the full address, so name the kind of failure instead
        raise FeedError(f"Could not download {shown}: {exception.__class__.__name__}") from exception


def _text(value, limit=None):
    """Feed text as a string PostgreSQL can store (it rejects NUL characters), cut to ``limit``."""
    text = str(value or "").replace("\x00", "")
    return text[:limit] if limit else text


def _parse_date(value):
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _parse_datetime(value):
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    # Older Pythons accept only exactly six digits of fractional seconds (CISA publishes four)
    text = re.sub(r"\.(\d+)", lambda match: "." + match.group(1)[:6].ljust(6, "0"), text, count=1)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def parse_kev(data):
    """Parse CISA's KEV catalog (JSON) and return a ``KevCatalog``. Raises ``FeedError`` if it looks wrong."""
    try:
        document = json.loads(data)
    except (ValueError, UnicodeDecodeError, RecursionError) as exception:
        raise FeedError(f"The KEV catalog is not valid JSON: {exception.__class__.__name__}") from exception
    if not isinstance(document, dict) or not isinstance(document.get("vulnerabilities"), list):
        raise FeedError("The KEV catalog has no list of vulnerabilities")

    catalog = KevCatalog(
        version=_text(document.get("catalogVersion"), 64),
        released_at=_parse_datetime(document.get("dateReleased")),
    )
    seen = set()
    for item in document["vulnerabilities"]:
        cve_id = str(item.get("cveID", "")).strip().upper() if isinstance(item, dict) else ""
        if not CVE_ID_PATTERN.match(cve_id) or cve_id in seen:
            catalog.skipped += 1
            continue
        seen.add(cve_id)
        cwes = item.get("cwes")
        catalog.entries.append(
            {
                "cve_id": cve_id,
                "vendor": _text(item.get("vendorProject"), 255),
                "product": _text(item.get("product"), 255),
                "name": _text(item.get("vulnerabilityName"), 500),
                "date_added": _parse_date(item.get("dateAdded")),
                "due_date": _parse_date(item.get("dueDate")),
                "known_ransomware": str(item.get("knownRansomwareCampaignUse") or "").strip().lower() == "known",
                "short_description": _text(item.get("shortDescription")),
                "required_action": _text(item.get("requiredAction")),
                "notes": _text(item.get("notes")),
                "cwes": [_text(cwe, 32) for cwe in cwes[:50]] if isinstance(cwes, list) else [],
            }
        )

    if len(catalog.entries) < MIN_KEV_ENTRIES:
        raise FeedError(
            f"The KEV catalog has only {len(catalog.entries)} usable entries; "
            f"expected at least {MIN_KEV_ENTRIES}, so it is probably truncated"
        )
    return catalog


def _score(value):
    """Return a score between 0 and 1 rounded to five places, as FIRST publishes them, or None."""
    try:
        number = Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None
    if not number.is_finite() or number < 0 or number > 1:
        return None
    return float(number.quantize(Decimal("0.00001")))


def parse_epss(data, wanted=None, max_bytes=None):
    """
    Parse FIRST's daily EPSS file (CSV, optionally gzipped) and return an ``EpssScores``.

    Only the CVE IDs in ``wanted`` are kept, when it is given; every row still counts towards the
    sanity check. ``max_bytes`` limits the decompressed size. Raises ``FeedError`` if it looks wrong.
    """
    if data[:2] == GZIP_MAGIC:
        data = gunzip(data, max_bytes, "EPSS file")
    elif max_bytes and len(data) > max_bytes:
        raise FeedError(f"The EPSS file is larger than the {_megabytes(max_bytes)} MB limit")
    rows = io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="replace", newline="")

    first = next(rows, "")
    match = EPSS_HEADER.search(first) if first.startswith("#") else None
    if not match:
        raise FeedError("The EPSS file does not start with its model version and score date")
    try:
        score_date = date.fromisoformat(match.group("date"))
    except ValueError as exception:
        raise FeedError(f"The EPSS file has an impossible score date ({match.group('date')})") from exception
    header = next(rows, "").strip().lower()
    if header.replace(" ", "") != "cve,epss,percentile":
        raise FeedError("The EPSS file does not have the columns cve, epss and percentile")

    result = EpssScores(model_version=_text(match.group("model"), 64), score_date=score_date, total_rows=0)
    try:
        _read_epss_rows(csv.reader(rows), wanted, result)
    except csv.Error as exception:
        raise FeedError(f"The EPSS file is not valid CSV: {exception}") from exception

    if result.total_rows < MIN_EPSS_ROWS:
        raise FeedError(
            f"The EPSS file has only {result.total_rows} rows; "
            f"expected at least {MIN_EPSS_ROWS}, so it is probably truncated"
        )
    return result


def _read_epss_rows(records, wanted, result):
    for record in records:
        if len(record) < 3:
            continue
        result.total_rows += 1
        cve_id = record[0].strip().upper()
        if wanted is not None and cve_id not in wanted:
            continue
        epss, percentile = _score(record[1]), _score(record[2])
        if CVE_ID_PATTERN.match(cve_id) and epss is not None and percentile is not None:
            result.scores[cve_id] = (epss, percentile)


def parse_epss_api(data, wanted=None):
    """
    Parse a response from FIRST's EPSS API and return ``{cve_id: (epss, percentile, score_date)}``.
    Only the CVE IDs in ``wanted`` are kept, when it is given, so an answer cannot add scores nobody
    asked for. Raises ``FeedError`` if the response is not a successful API answer.
    """
    try:
        document = json.loads(data)
    except (ValueError, UnicodeDecodeError, RecursionError) as exception:
        raise FeedError(f"The EPSS API answer is not valid JSON: {exception.__class__.__name__}") from exception
    if not isinstance(document, dict) or str(document.get("status", "")).upper() != "OK":
        raise FeedError("The EPSS API did not answer OK")
    scores = {}
    rows = document.get("data")
    for item in rows if isinstance(rows, list) else []:
        if not isinstance(item, dict):
            continue
        cve_id = str(item.get("cve", "")).strip().upper()
        if wanted is not None and cve_id not in wanted:
            continue
        epss, percentile = _score(item.get("epss")), _score(item.get("percentile"))
        score_date = _parse_date(item.get("date"))
        if CVE_ID_PATTERN.match(cve_id) and epss is not None and percentile is not None and score_date:
            scores[cve_id] = (epss, percentile, score_date)
    return scores
