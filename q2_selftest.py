#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Q2 Self-Test: fast, offline regression checks for archive_wayback.py.

  python q2_selftest.py            run everything (about 10-20 seconds)
  python q2_selftest.py -k cdx     run tests whose name contains "cdx"
  python q2_selftest.py -v         show captured program output for failures
  python q2_selftest.py --list     list test names

Guarantees:
  * every test runs in its own temporary folder; real archives in downloads/
    are never read or written;
  * the network is replaced by a synthetic Wayback Machine, and raw socket
    connections are blocked, so no request can leave this computer;
  * archive_wayback.py is imported, not modified.

Exit code 0 = all passed, 1 = failures. Standard library only.
"""

import base64
import builtins
import contextlib
import csv
import email.message
import gzip
import hashlib
import html.parser
import io
import json
import os
import re
import shutil
import socket
import sys
import tempfile
import time
import tokenize
import traceback
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
MAIN_FILE = os.path.join(HERE, "archive_wayback.py")
sys.path.insert(0, HERE)

import archive_wayback as aw  # noqa: E402

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
DIM = "\033[90m"
RESET = "\033[0m"


def paint(text, color):
    if os.environ.get("NO_COLOR") or not sys.stdout.isatty():
        return text
    return color + text + RESET


# ====================================================================
#  Synthetic network
# ====================================================================

class NetworkBlocked(AssertionError):
    pass


def wayback_digest(data: bytes) -> str:
    """CDX digest format: base32(SHA-1), upper case as Wayback returns it."""
    return base64.b32encode(hashlib.sha1(data).digest()).decode("ascii")


class FakeResponse:
    def __init__(self, body: bytes, content_type="application/octet-stream"):
        self._buf = io.BytesIO(body)
        self.headers = email.message.Message()
        self.headers["Content-Type"] = content_type
        self.headers["Content-Length"] = str(len(body))

    def read(self, n=-1):
        return self._buf.read(n)

    def __iter__(self):
        return iter(self._buf.read().splitlines(keepends=True))

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass


def http_error(url, code, retry_after=None):
    hdrs = email.message.Message()
    if retry_after is not None:
        hdrs["Retry-After"] = str(retry_after)
    return urllib.error.HTTPError(url, code, f"HTTP {code}", hdrs, None)


class FakeWayback:
    """Minimal stand-in for web.archive.org CDX and id_ playback endpoints.

    captures: list of dicts {url, ts, body, mime}
    status_history: list of (url, ts, status) for removed-page analysis
    overrides: list of callables(url, params) -> response/exception/None,
               consulted first, so a test can inject failures.
    """

    def __init__(self):
        self.captures = []
        self.status_history = []
        self.overrides = []
        self.calls = []
        self.playback_body_override = {}   # (url, ts) -> bytes served instead

    def add(self, url, ts, body, mime="text/html"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.captures.append({"url": url, "ts": ts, "body": body, "mime": mime})
        self.status_history.append((url, ts, "200"))
        return wayback_digest(body)

    def cdx_lines(self, params):
        url_value = params.get("url", "")
        match_type = params.get("matchType", "exact")
        rows = []
        for c in self.captures:
            bare = re.sub(r"^https?://", "", c["url"])
            if match_type in ("domain", "host"):
                ok = urllib.parse.urlsplit(c["url"]).hostname.endswith(url_value.split("/")[0])
            elif match_type == "prefix":
                ok = bare.startswith(url_value)
            else:
                ok = bare.rstrip("/") == url_value.rstrip("/")
            if ok:
                rows.append(f"{c['url']} {c['ts']} {wayback_digest(c['body'])} {c['mime']} 200 {len(c['body'])}")
        return rows

    def __call__(self, req, timeout=None, **kwargs):
        url = req.full_url if hasattr(req, "full_url") else str(req)
        self.calls.append(url)
        parsed = urllib.parse.urlsplit(url)
        params = dict(urllib.parse.parse_qsl(parsed.query))
        for override in list(self.overrides):
            result = override(url, params)
            if isinstance(result, BaseException):
                raise result
            if result is not None:
                return result
        if parsed.netloc != "web.archive.org":
            raise NetworkBlocked(f"unexpected host in self-test: {url}")
        if parsed.path == "/cdx/search/cdx":
            if params.get("fl") == "original,timestamp,statuscode":
                lines = [f"{u} {t} {s}" for u, t, s in self.status_history]
            else:
                lines = self.cdx_lines(params)
            return FakeResponse(("\n".join(lines) + ("\n" if lines else "")).encode(), "text/plain")
        m = re.match(r"^/web/(\d+)id_/(.+)$", parsed.path + (("?" + parsed.query) if parsed.query else ""))
        if m:
            ts, original = m.group(1), m.group(2)
            for c in self.captures:
                if c["ts"] == ts and c["url"] == original:
                    body = self.playback_body_override.get((original, ts), c["body"])
                    return FakeResponse(body, c["mime"])
            raise http_error(url, 404)
        raise NetworkBlocked(f"unexpected Wayback path in self-test: {url}")

    def count(self, pattern):
        return sum(1 for u in self.calls if re.search(pattern, u))


# ====================================================================
#  Test harness
# ====================================================================

TESTS = []


def test(name):
    def deco(fn):
        TESTS.append((name, fn))
        return fn
    return deco


class Inputs:
    def __init__(self):
        self.queue = []
        self.prompts = []

    def push(self, *answers):
        self.queue.extend(answers)

    def __call__(self, prompt=""):
        self.prompts.append(prompt)
        if not self.queue:
            raise AssertionError(f"unexpected input() prompt: {prompt!r}")
        return self.queue.pop(0)


class Ctx:
    def __init__(self, tmp):
        self.tmp = tmp
        self.net = FakeWayback()
        self.inputs = Inputs()

    def archive(self, domain="example.com"):
        return os.path.join(aw.BASE_ARCHIVE_DIR, aw.sanitize_segment(domain))


def _blocked_connect(*args, **kwargs):
    raise NetworkBlocked("raw socket connection attempted during self-test")


def reset_module_state():
    aw.SHUTDOWN.clear()
    aw.THROTTLE._pause_until = 0.0
    aw.CIRCUIT_BREAKER._errors = 0
    aw.CIRCUIT_BREAKER._open_until = 0.0
    aw.REQUEST_PACER.interval = 0.0
    aw.REQUEST_PACER._next_start = 0.0
    aw._STORE_VERIFY_CACHE.clear()
    aw.RETRY_STATS.reset()
    aw._LINK_WARNED["done"] = False


@contextlib.contextmanager
def sandbox():
    tmp = tempfile.mkdtemp(prefix="q2_selftest_")
    ctx = Ctx(tmp)
    saved = {
        "urlopen": urllib.request.urlopen,
        "connect": socket.socket.connect,
        "input": builtins.input,
        "base": aw.BASE_ARCHIVE_DIR,
        "retry_delay": aw.RETRY_DELAY,
        "cdx_retry_delay": aw.CDX_RETRY_DELAY,
        "workers": aw.MAX_WORKERS,
        "cdx_mode": aw.CDX_FETCH_MODE,
        "cdx_endpoint": aw.CDX_ENDPOINT,
        "cdx_timeout": aw.CDX_REQUEST_TIMEOUT,
        "cdx_temp": aw.CDX_TEMP_ROOT,
    }
    try:
        urllib.request.urlopen = ctx.net
        socket.socket.connect = _blocked_connect
        builtins.input = ctx.inputs
        aw.BASE_ARCHIVE_DIR = os.path.join(tmp, "downloads")
        os.makedirs(aw.BASE_ARCHIVE_DIR, exist_ok=True)
        aw.RETRY_DELAY = 0
        aw.CDX_FETCH_MODE = "inline"   # the synthetic network lives in this process only
        aw.CDX_RETRY_DELAY = 0
        reset_module_state()
        yield ctx
    finally:
        aw.close_logger()
        urllib.request.urlopen = saved["urlopen"]
        socket.socket.connect = saved["connect"]
        builtins.input = saved["input"]
        aw.BASE_ARCHIVE_DIR = saved["base"]
        aw.RETRY_DELAY = saved["retry_delay"]
        aw.CDX_RETRY_DELAY = saved["cdx_retry_delay"]
        aw.MAX_WORKERS = saved["workers"]
        aw.CDX_FETCH_MODE = saved["cdx_mode"]
        aw.CDX_ENDPOINT = saved["cdx_endpoint"]
        aw.CDX_REQUEST_TIMEOUT = saved["cdx_timeout"]
        aw.CDX_TEMP_ROOT = saved["cdx_temp"]
        reset_module_state()
        shutil.rmtree(tmp, ignore_errors=True)


def check(condition, message="check failed"):
    if not condition:
        raise AssertionError(message)


def eq(actual, expected, label="value"):
    if actual != expected:
        raise AssertionError(f"{label}: expected {expected!r}, got {actual!r}")


def read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        h.update(f.read())
    return h.hexdigest()


# ====================================================================
#  Synthetic website
# ====================================================================

PAGE_V1 = """<!DOCTYPE html><html><head><title>Example</title>
<link rel="stylesheet" href="/style.css"></head>
<body><a href="/about/">About</a> <img src="/img/logo.png">
<a href="/docs/a/report.pdf">Report A</a> <a href="/docs/b/report.pdf">Report B</a>
Contact: press@acme-test.org</body></html>"""
PAGE_V2 = PAGE_V1.replace("Example</title>", "Example v2</title>")
ABOUT = '<!DOCTYPE html><html><body><a href="/">Home</a> About us</body></html>'
CSS = "body{background:url(/img/logo.png)}"
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32 + b"IEND\xaeB`\x82"
PDF_A = b"%PDF-1.4\n1 0 obj<</Author (Alice Example)>>endobj\nstartxref\n0\n%%EOF\n"
PDF_B = b"%PDF-1.4\n1 0 obj<</Author (Bob Example)>>endobj\nstartxref\n0\n%%EOF\n"
GZ_PAGE = gzip.compress(b"<!DOCTYPE html><html><body>gzip wrapped page</body></html>", mtime=0)


def build_site(net):
    net.add("http://example.com/", "20200101000000", PAGE_V1)
    net.add("http://example.com/", "20210101000000", PAGE_V2)
    net.add("http://example.com/about/", "20200101000000", ABOUT)
    net.add("http://example.com/style.css", "20200101000000", CSS, "text/css")
    net.add("http://example.com/img/logo.png", "20200101000000", PNG, "image/png")
    # Same file name and same date: exercises the 02_DOCUMENTS collision suffix.
    net.add("http://example.com/docs/a/report.pdf", "20200101000000", PDF_A, "application/pdf")
    net.add("http://example.com/docs/b/report.pdf", "20200101000001", PDF_B, "application/pdf")
    net.add("http://example.com/gz.html", "20200101000000", GZ_PAGE, "text/html")
    # Removed page: archived OK, later 404.
    net.status_history.append(("http://example.com/about/", "20220101000000", "404"))


def cdx_search_params(net):
    """Query parameters of CDX capture searches (not status-history requests)."""
    out = []
    for u in net.calls:
        if "/cdx/search/cdx" not in u:
            continue
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(u).query))
        if q.get("fl") != "original,timestamp,statuscode":
            out.append(q)
    return out


def answers_first_run(ctx, target="example.com"):
    # target, start, end, include, exclude, start-downloading
    ctx.inputs.push(target, "", "", "", "", "")


# ====================================================================
#  Tests: code health
# ====================================================================

def _string_quote(token_text):
    body = token_text.lstrip("rRbBuUfF")
    return body[:1]


@test("syntax: compiles and stays Python 3.9-compatible")
def t_py39_syntax(ctx):
    import ast
    src = open(MAIN_FILE, encoding="utf-8").read()
    compile(src, MAIN_FILE, "exec")
    ast.parse(src, feature_version=(3, 9))
    # PEP 701 (3.12+) allows reusing the enclosing quote inside an f-string;
    # 3.9-3.11 reject the whole file. ast.feature_version does not catch it.
    problems = []
    if hasattr(tokenize, "FSTRING_START"):
        stack = []
        with open(MAIN_FILE, "rb") as f:
            for tok in tokenize.tokenize(f.readline):
                if tok.type == tokenize.FSTRING_START:
                    q = _string_quote(tok.string)
                    if stack and q == stack[-1]:
                        problems.append(tok.start[0])
                    stack.append(q)
                elif tok.type == tokenize.FSTRING_END:
                    stack.pop()
                elif tok.type == tokenize.STRING and stack:
                    if _string_quote(tok.string) == stack[-1]:
                        problems.append(tok.start[0])
    check(not problems, f"f-string quote reuse (needs Python 3.12+) on lines: {sorted(set(problems))}")


@test("syntax: Q2 imports only the standard library")
def t_stdlib_only(ctx):
    import ast
    tree = ast.parse(open(MAIN_FILE, encoding="utf-8").read())
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            imported.add(node.module.split(".")[0])
    allowed = set(getattr(sys, "stdlib_module_names", ())) or imported
    extra = sorted(m for m in imported if m not in allowed and m != "__future__")
    check(not extra, f"non-stdlib imports: {extra}")


@test("import: a fresh import creates no files or folders and opens no sockets")
def t_import_side_effects(ctx):
    import subprocess
    work = os.path.join(ctx.tmp, "import_probe")
    os.makedirs(work)
    shutil.copy2(MAIN_FILE, os.path.join(work, "archive_wayback.py"))
    before = sorted(os.listdir(work))
    probe = ("import socket, sys\n"
             "def deny(*a, **k): raise SystemExit('socket used during import')\n"
             "socket.socket.connect = deny\n"
             "socket.create_connection = deny\n"
             "sys.path.insert(0, '.')\n"
             "import archive_wayback as aw\n"
             "print(aw.TOOL_VERSION)\n")
    result = subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", probe], cwd=work,
                            capture_output=True, text=True, timeout=60)
    eq(result.returncode, 0, "import failed: " + result.stderr[-500:])
    eq(result.stdout.strip(), aw.TOOL_VERSION, "TOOL_VERSION")
    eq(sorted(os.listdir(work)), before, "files or folders created by import")


# ====================================================================
#  Tests: small helpers
# ====================================================================

@test("helpers: menu parsing ('01', '1', empty, '0', junk)")
def t_menu(ctx):
    eq(aw.parse_menu_choice("01"), "download")
    eq(aw.parse_menu_choice(" 2 "), "reports")
    eq(aw.parse_menu_choice("3"), "verify")
    eq(aw.parse_menu_choice("04"), "exit")
    eq(aw.parse_menu_choice("q"), "exit")
    for bad in ("", "0", "00", "5", "abc", None):
        eq(aw.parse_menu_choice(bad), None, f"choice {bad!r}")


@test("dates: validation uses the real calendar")
def t_dates(ctx):
    eq(aw.validate_cdx_date(""), "")
    eq(aw.validate_cdx_date("2019"), "2019")
    eq(aw.validate_cdx_date("201901"), "201901")
    eq(aw.validate_cdx_date("2019-01-31"), "20190131")
    eq(aw.validate_cdx_date("20200229"), "20200229", "leap day")
    eq(aw.validate_cdx_date("20200101120000"), "20200101120000", "full CDX timestamp")
    for bad in ("19", "2019131", "20191301", "20190132", "abcd", "2019013",
                "20190229", "20190431", "2020010125", "202001011260"):
        eq(aw.validate_cdx_date(bad), None, f"date {bad!r}")


@test("dates: ranges of different precision are compared by calendar period")
def t_date_ranges(ctx):
    ok = [("20200101", "2020"), ("2020", "20201231"), ("2020", "20200101"), ("20200101", "20200101"),
          ("20201231", "202012"), ("201912", "2020"), ("2020", "2020"), ("", "2019"), ("2019", "")]
    for a, b in ok:
        eq(aw.cdx_range_problem(a, b), None, f"valid range {a}..{b}")
    bad = [("2021", "2019"), ("20200102", "20200101"), ("202002", "20200131"), ("2021", "202012")]
    for a, b in bad:
        check(aw.cdx_range_problem(a, b), f"reversed range {a}..{b} accepted")
    eq(aw.describe_cdx_range("20200101", "2020"), "2020-01-01 00:00:00 to 2020-12-31 23:59:59")
    eq(aw.describe_cdx_range("2020", "20200101"), "2020-01-01 00:00:00 to 2020-01-01 23:59:59")


@test("dates: the CDX request gets the dates as typed; a reversed range is asked again")
def t_date_cdx_request(ctx):
    build_site(ctx.net)
    # 1) 20200101..2020 is valid and must reach CDX unchanged (no swap, no rewrite)
    ctx.inputs.push("example.com", "20200101", "2020", "", "", "")
    run_quiet(aw.mode_download)
    cdx = cdx_search_params(ctx.net)
    check(cdx, "no CDX search request")
    eq((cdx[0].get("from"), cdx[0].get("to")), ("20200101", "2020"), "CDX from/to")
    # 2) reversed range: asked again, never swapped; the corrected range is used
    ctx.net.calls.clear()
    ctx.inputs.push("example.com", "2021", "2019", "2019", "2021", "", "", "")
    _, out = run_quiet(aw.mode_download)
    check("Enter the dates again" in out, "reversed range not reported")
    cdx = cdx_search_params(ctx.net)
    eq((cdx[0].get("from"), cdx[0].get("to")), ("2019", "2021"), "CDX from/to after re-entry")
    eq(ctx.inputs.queue, [], "prompts")


@test("eta: rate comes only from real downloads; no guess without data")
def t_eta(ctx):
    eq(aw.estimate_eta(0, 100, 10), None)
    eq(aw.estimate_eta(3, 100, 10), None, "too few downloads")
    eq(aw.estimate_eta(50, 100, 2), None, "too little time")
    eq(round(aw.estimate_eta(50, 100, 10)), 10)
    eq(aw.estimate_eta(100, 100, 10), None, "finished")
    eq(aw.estimate_eta(5, 0, 10), None, "nothing to download")
    eq(aw.format_duration(65), "01:05")
    eq(aw.format_duration(3725), "1:02:05")


def _detail(counters, total, expected, net_elapsed):
    c = {"done": 0, "reused": 0, "failed": 0, "interrupted": 0, "bytes": 0, "net_done": 0, "net_started": 100.0}
    c.update(counters)
    return aw.download_progress_detail(c, total, expected, 100.0 + net_elapsed)


def _eta_seconds(detail):
    m = re.search(r"ETA ~(\d+):(\d+)(?::(\d+))?", detail)
    if not m:
        return None
    parts = [int(x) for x in m.groups() if x is not None]
    return parts[0] * 60 + parts[1] if len(parts) == 2 else parts[0] * 3600 + parts[1] * 60 + parts[2]


@test("eta: first run - ETA from network rate")
def t_eta_first_run(ctx):
    # 1000 files, all need downloading; 100 done in 100 s -> ~900 s left
    d = _detail({"done": 100, "net_done": 100, "bytes": 1_000_000}, 1000, 1000, 100.0)
    eta = _eta_seconds(d)
    check(eta is not None and 880 <= eta <= 920, d)
    check("@ " in d, "speed missing: " + d)


@test("eta: rerun with many reused files - reuse does not inflate the rate")
def t_eta_rerun_reuse(ctx):
    # 900 reused instantly, 100 need the network; 8 downloaded in 8 s -> ~92 s left.
    # The old formula (all processed / elapsed) said about 1 s.
    d = _detail({"done": 8, "reused": 900, "net_done": 8}, 1000, 100, 8.0)
    eta = _eta_seconds(d)
    check(eta is not None and 85 <= eta <= 100, "ETA should be ~92 s: " + d)
    check(aw.estimate_eta(8, 100, 8.0) is not None)


@test("eta: all files reused - no ETA and no speed is shown")
def t_eta_all_reused(ctx):
    c = {"done": 0, "reused": 500, "net_done": 0, "net_started": None}
    base = {"failed": 0, "interrupted": 0, "bytes": 0}
    base.update(c)
    d = aw.download_progress_detail(base, 1000, 0, 50.0)
    check("ETA" not in d and "@ " not in d, d)
    # integration: a real rerun where every record is already in _store
    build_site(ctx.net)
    domain_dir = ctx.archive()
    os.makedirs(domain_dir)
    recs = _records_for(ctx.net)
    run_quiet(aw.run_downloads, recs, domain_dir, {})
    eq(aw.expected_network_downloads(recs, domain_dir), 0, "expected downloads after first run")
    seen = []
    real_update = aw.ConsoleStatus.update
    aw.ConsoleStatus.update = lambda self, detail: seen.append(detail)
    try:
        (counters, _, _), _ = run_quiet(aw.run_downloads, recs, domain_dir, {})
    finally:
        aw.ConsoleStatus.update = real_update
    eq((counters["done"], counters["reused"], counters["net_done"]), (0, len(recs), 0))
    check(seen and not any("ETA" in s or "@ " in s for s in seen), seen[-3:])


@test("helpers: URL normalisation, local-path detection, sanitising")
def t_urls(ctx):
    eq(aw.get_domain(aw.normalize_url("Example.COM:80/x")), "example.com")
    eq(aw.get_domain("https://example.com:8443/"), "example.com:8443")
    check(aw._looks_like_local_path(r"C:\archives\x"))
    check(aw._looks_like_local_path("./x"))
    check(not aw._looks_like_local_path("example.com/path"))
    check(not aw._looks_like_local_path("https://example.com/a"))
    eq(aw.sanitize_segment("CON"), "_CON")
    eq(aw.sanitize_segment('a<b>:c'), "a_b__c")


@test("helpers: Retry-After parsing is bounded")
def t_retry_after(ctx):
    eq(aw.parse_retry_after(None), 30)
    eq(aw.parse_retry_after("12"), 12)
    eq(aw.parse_retry_after("99999"), 600)
    eq(aw.parse_retry_after("garbage"), 30)


@test("helpers: permanent vs transient failure classification")
def t_permanent(ctx):
    check(aw.is_permanent_download_failure(http_error("u", 404)))
    check(not aw.is_permanent_download_failure(http_error("u", 503)))
    check(not aw.is_permanent_download_failure(http_error("u", 429)))
    check(aw.is_permanent_download_failure(ValueError("x")))
    check(not aw.is_permanent_download_failure(urllib.error.URLError("down")))
    # Legacy queue rows (before the [PERMANENT] marker) stored plain text.
    check(aw.failed_row_is_permanent({"reason": "Wayback SHA-1 digest mismatch — file rejected"}))
    check(aw.failed_row_is_permanent({"reason": "[PERMANENT] anything"}))
    check(not aw.failed_row_is_permanent({"reason": "<urlopen error timed out>"}))


@test("console: status line works without a terminal and reports STOP on Ctrl+C")
def t_console_status(ctx):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        with aw.ConsoleStatus("Job", detail="d"):
            pass
        try:
            with aw.ConsoleStatus("Job2", detail="d"):
                raise KeyboardInterrupt
        except KeyboardInterrupt:
            pass
    out = buf.getvalue()
    check("[DONE] Job" in out, out)
    check("[STOP] Job2" in out, out)
    check("\x1b" not in out, "ANSI codes written to a non-terminal")


# ====================================================================
#  Tests: CDX
# ====================================================================

@test("cdx: URL building (domain / exact / resumeKey / path scope)")
def t_cdx_url(ctx):
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(
        aw.build_cdx_url("example.com", "2019", "", "domain", resume_key="K")).query))
    eq(q["matchType"], "domain")
    eq(q["resumeKey"], "K")
    eq(q["from"], "2019")
    check("to" not in q)
    eq(q["collapse"], "digest")
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(
        aw.build_cdx_url("example.com", "", "", "exact", target_url="example.com/a?b=1")).query))
    eq(q["url"], "example.com/a?b=1")
    check("matchType" not in q)


@test("cdx: page parsing, resumeKey extraction, malformed lines")
def t_cdx_parse(ctx):
    body = (b"http://e.com/ 20200101000000 AAAA text/html 200 10\n"
            b"broken line\n\nRESUMEKEY123\n")
    ctx.net.overrides.append(lambda url, p: FakeResponse(body))
    raw = []
    with contextlib.redirect_stdout(io.StringIO()):
        records, key = aw.fetch_cdx_page("https://web.archive.org/cdx/search/cdx?x", raw_sink=raw)
    eq(len(records), 1)
    eq(records[0]["timestamp"], "20200101000000")
    eq(key, "RESUMEKEY123")
    eq(len(raw), 4, "raw lines preserved before parsing")


@test("cdx: empty answer = no captures; garbage answer = error, not 'no data'")
def t_cdx_empty_vs_garbage(ctx):
    ctx.net.overrides.append(lambda url, p: FakeResponse(b""))
    with contextlib.redirect_stdout(io.StringIO()):
        records, key = aw.fetch_cdx_page("https://web.archive.org/cdx/search/cdx?x")
    eq((records, key), ([], None))
    ctx.net.overrides[:] = [lambda url, p: FakeResponse(b"<html>Service error</html>\n")]
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            aw.fetch_cdx_page("https://web.archive.org/cdx/search/cdx?x")
    except RuntimeError:
        return
    raise AssertionError("garbage CDX response was accepted")


@test("cdx: pagination follows resumeKey and stops on a repeated key")
def t_cdx_pages(ctx):
    pages = {None: b"http://e.com/a 20200101000000 AAAA text/html 200 1\n\nK1\n",
             "K1": b"http://e.com/b 20200101000000 BBBB text/html 200 1\n\nK2\n",
             "K2": b"http://e.com/c 20200101000000 CCCC text/html 200 1\n\nK2\n"}
    ctx.net.overrides.append(lambda url, p: FakeResponse(pages[p.get("resumeKey")]))
    with contextlib.redirect_stdout(io.StringIO()):
        records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain", domain_dir=ctx.tmp)
    eq([r["original"] for r in records], ["http://e.com/a", "http://e.com/b", "http://e.com/c"])
    eq(err, None)
    eq(ctx.net.count("resumeKey=K2"), 1, "repeated key must not loop")
    check(os.path.isfile(os.path.join(ctx.tmp, aw.DIR_REPORTS, "cdx_raw", "domain_page001.txt")))


@test("cdx: one retry on 503, then success")
def t_cdx_retry(ctx):
    state = {"n": 0}

    def flaky(url, p):
        state["n"] += 1
        if state["n"] == 1:
            return http_error(url, 503)
        return FakeResponse(b"http://e.com/ 20200101000000 AAAA text/html 200 1\n")
    ctx.net.overrides.append(flaky)
    with contextlib.redirect_stdout(io.StringIO()):
        records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
    eq(len(records), 1)
    eq(err, None)
    eq(state["n"], 2)


@test("cdx: 429 stops immediately (no retry into the cooldown)")
def t_cdx_429(ctx):
    ctx.net.overrides.append(lambda url, p: http_error(url, 429, retry_after=1))
    with contextlib.redirect_stdout(io.StringIO()):
        records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
    eq((records, err), ([], "429"))
    eq(len(ctx.net.calls), 1)
    check(aw.THROTTLE.remaining() > 0, "shared cooldown not activated")


@test("cdx: 404 is not retried")
def t_cdx_404(ctx):
    ctx.net.overrides.append(lambda url, p: http_error(url, 404))
    with contextlib.redirect_stdout(io.StringIO()):
        records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
    eq(err, "404")
    eq(len(ctx.net.calls), 1)


@test("cdx: failure on page 2 keeps page 1 and reports partial result")
def t_cdx_partial(ctx):
    def handler(url, p):
        if p.get("resumeKey"):
            return http_error(url, 503)
        return FakeResponse(b"http://e.com/a 20200101000000 AAAA text/html 200 1\n\nK1\n")
    ctx.net.overrides.append(handler)
    with contextlib.redirect_stdout(io.StringIO()):
        records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
    eq(len(records), 1)
    eq(err, "503")


@test("cdx: broad query timeout falls back to host scope")
def t_cdx_fallback(ctx):
    build_site(ctx.net)

    def timeout_domain(url, p):
        if p.get("matchType") == "domain":
            return urllib.error.URLError(TimeoutError("timed out"))
        return None
    ctx.net.overrides.append(timeout_domain)
    with contextlib.redirect_stdout(io.StringIO()):
        records, used, status = aw.fetch_cdx_records("example.com", "", "", ctx.tmp)
    eq(used, "host")
    eq(len(records), len(ctx.net.captures))
    eq(ctx.net.count("matchType=domain"), 2, "domain query: initial + one retry")
    eq(status["state"], "partial", "narrower host scope after a failed domain query is not complete")


@test("cdx: diagnostics never call a failed search 'no captures'")
def t_cdx_diag(ctx):
    check("No captures found" in aw.diagnose_failure_message([]))
    check("No captures found" not in aw.diagnose_failure_message(["503"]))
    check("timed out" in aw.diagnose_failure_message(["TIMEOUT", "504"]))


# ====================================================================
#  Tests: downloading into _store
# ====================================================================

def _store_target(ctx, name="x"):
    path = os.path.join(ctx.tmp, "_store", "ab", name)
    return path


@test("download: verified SHA-1 digest, atomic .part handling")
def t_dl_ok(ctx):
    body = b"hello world"
    ctx.net.overrides.append(lambda url, p: FakeResponse(body))
    store = _store_target(ctx)
    size, sha, err = aw._download_to_store("https://web.archive.org/web/1id_/u", store, wayback_digest(body))
    eq(err, None)
    eq(size, len(body))
    eq(sha, hashlib.sha256(body).hexdigest())
    eq(open(store, "rb").read(), body)
    check(not os.path.exists(store + ".part"))


@test("download: digest mismatch is rejected and marked permanent")
def t_dl_mismatch(ctx):
    ctx.net.overrides.append(lambda url, p: FakeResponse(b"other bytes"))
    store = _store_target(ctx)
    size, sha, err = aw._download_to_store("https://web.archive.org/web/1id_/u", store, wayback_digest(b"expected"))
    check(err is not None and "digest mismatch" in str(err))
    check(aw.is_permanent_download_failure(err))
    check(not os.path.exists(store), "rejected bytes reached _store")
    check(not os.path.exists(store + ".part"))
    eq(len(ctx.net.calls), 1, "mismatch must not be retried")


@test("download: empty response is permanent")
def t_dl_empty(ctx):
    ctx.net.overrides.append(lambda url, p: FakeResponse(b""))
    _, _, err = aw._download_to_store("https://web.archive.org/web/1id_/u", _store_target(ctx), "AAAA")
    check(err is not None and aw.is_permanent_download_failure(err))


@test("download: transient network error is retried and counted")
def t_dl_retry(ctx):
    body = b"payload"
    state = {"n": 0}

    def flaky(url, p):
        state["n"] += 1
        if state["n"] < 3:
            return urllib.error.URLError("connection reset")
        return FakeResponse(body)
    ctx.net.overrides.append(flaky)
    _, _, err = aw._download_to_store("https://web.archive.org/web/1id_/u", _store_target(ctx), wayback_digest(body))
    eq(err, None)
    eq(state["n"], 3)
    eq(aw.RETRY_STATS.snapshot()[0], 2)


@test("download: 404 is permanent and not retried")
def t_dl_404(ctx):
    ctx.net.overrides.append(lambda url, p: http_error(url, 404))
    _, _, err = aw._download_to_store("https://web.archive.org/web/1id_/u", _store_target(ctx), "AAAA")
    check(aw.is_permanent_download_failure(err))
    eq(len(ctx.net.calls), 1)


@test("download: no new request is started after Ctrl+C")
def t_dl_shutdown(ctx):
    aw.SHUTDOWN.set()
    _, _, err = aw._download_to_store("https://web.archive.org/web/1id_/u", _store_target(ctx), "AAAA")
    eq(ctx.net.calls, [])
    check(err is not None and not aw.is_permanent_download_failure(err), "interrupt must stay transient")


# ====================================================================
#  Tests: database and failure queue
# ====================================================================

@test("db: append_db upserts by (url, timestamp) and migrates old headers")
def t_db_upsert(ctx):
    path = os.path.join(ctx.tmp, aw.DB_CSV)
    with open(path, "w", encoding="utf-8-sig", newline="") as f:
        w = csv.writer(f)
        w.writerow(["original_url", "timestamp", "digest", "store_path"])   # old column order
        w.writerow(["http://e.com/", "1", "D1", "_store/D1/D1"])
    row = ["D2", "http://e.com/", "1", "text/html", "200", "5", "abc", "_store/D2/D2", "now"]
    aw.append_db(ctx.tmp, [row, ["D3", "http://e.com/x", "2", "", "", "", "", "", ""]])
    rows = read_csv(path)
    eq(len(rows), 2, "same capture must be updated, not duplicated")
    eq(rows[0]["digest"], "D2")
    eq(list(rows[0].keys()), aw.DB_HEADER)
    check(not os.path.exists(path + ".tmp"))


@test("queue: write_failed_csv deduplicates and removes an empty queue")
def t_queue_write(ctx):
    row = ["http://e.com/", "1", "D", "", "", "", "boom"]
    aw.write_failed_csv(ctx.tmp, [row, list(row), {"original_url": "http://e.com/", "timestamp": "1", "digest": "d"}])
    path = os.path.join(ctx.tmp, aw.FAILED_CSV)
    eq(len(read_csv(path)), 1)
    aw.write_failed_csv(ctx.tmp, [])
    check(not os.path.exists(path))


def _records_for(net):
    return [{"original": c["url"], "timestamp": c["ts"], "digest": wayback_digest(c["body"]),
             "mimetype": c["mime"], "statuscode": "200", "length": str(len(c["body"]))}
            for c in net.captures]


@test("queue: Ctrl+C during download keeps old permanent rows and requeues unfinished")
def t_queue_interrupt(ctx):
    build_site(ctx.net)
    domain_dir = ctx.archive()
    os.makedirs(domain_dir)
    permanent = {"original_url": "http://example.com/old.pdf", "timestamp": "2019", "digest": "OLD",
                 "mimetype": "", "statuscode": "", "length": "", "reason": "[PERMANENT] HTTP Error 404"}
    real_wait = aw.wait
    state = {"n": 0}

    def interrupting_wait(*a, **k):
        state["n"] += 1
        if state["n"] >= 2:
            raise KeyboardInterrupt
        return real_wait(*a, **k)
    aw.wait = interrupting_wait
    aw.MAX_WORKERS = 1
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            aw.run_downloads(_records_for(ctx.net), domain_dir, {}, preserve_rows=[permanent],
                             requeue_unfinished=True)
        raise AssertionError("KeyboardInterrupt was swallowed")
    except KeyboardInterrupt:
        pass
    finally:
        aw.wait = real_wait
    queue = read_csv(os.path.join(domain_dir, aw.FAILED_CSV))
    urls = {r["original_url"] for r in queue}
    check("http://example.com/old.pdf" in urls, "permanent row lost after Ctrl+C")
    db = read_csv(os.path.join(domain_dir, aw.DB_CSV)) if os.path.exists(os.path.join(domain_dir, aw.DB_CSV)) else []
    done = {(r["original_url"], r["timestamp"]) for r in db}
    for c in ctx.net.captures:
        key = (c["url"], c["ts"])
        check(key in done or c["url"] in urls, f"capture {key} neither saved nor queued")
    check(all(not aw.failed_row_is_permanent(r) for r in queue if r["original_url"] != "http://example.com/old.pdf"),
          "interrupted rows must be transient")


@test("queue: a preserved row is dropped once its capture downloads")
def t_queue_drop_success(ctx):
    build_site(ctx.net)
    domain_dir = ctx.archive()
    os.makedirs(domain_dir)
    rec = _records_for(ctx.net)[0]
    stale = {"original_url": rec["original"], "timestamp": rec["timestamp"], "digest": rec["digest"],
             "mimetype": "", "statuscode": "", "length": "", "reason": "timed out"}
    with contextlib.redirect_stdout(io.StringIO()):
        aw.run_downloads([rec], domain_dir, {}, preserve_rows=[stale])
    check(not os.path.exists(os.path.join(domain_dir, aw.FAILED_CSV)), "stale transient row kept")


# ====================================================================
#  Tests: offline views and link rewriting
# ====================================================================

@test("views: link rewriter makes local links relative")
def t_rewriter(ctx):
    a = os.path.join(ctx.tmp, "v", "e.com", "index.html")
    b = os.path.join(ctx.tmp, "v", "e.com", "about", "index.html")
    os.makedirs(os.path.dirname(b))
    open(a, "w").write('<html><a href="/about/">x</a><a href="http://other.org/">y</a></html>')
    open(b, "w").write('<html><a href="/">home</a></html>')
    edges = []
    changed = aw.rewrite_links_in_group([("http://e.com/", a), ("http://e.com/about/", b)], edges)
    check(changed >= 2, f"changed={changed}")
    text = open(a, encoding="utf-8").read()
    check('href="about/index.html"' in text, text)
    check('http://other.org/' in text, "external link must be kept")
    check(any(not local for _, _, local in edges), "external edge not recorded")


@test("views: document planner adds collision suffix deterministically")
def t_planner(ctx):
    domain_dir = ctx.archive()
    rows = []
    for name, body in (("a", PDF_A), ("b", PDF_B)):
        d = wayback_digest(body)
        store = aw.store_path_for(domain_dir, d)
        os.makedirs(os.path.dirname(store), exist_ok=True)
        open(store, "wb").write(body)
        rows.append({"original_url": f"http://e.com/{name}/report.pdf", "timestamp": "20200101000000",
                     "digest": d, "mimetype": "application/pdf", "store_path": os.path.relpath(store, domain_dir)})
    plans = aw.plan_type_views(domain_dir, rows)
    names = [os.path.basename(p["dest"]) for p in plans]
    eq(names[0], "2020-01-01_report.pdf")
    check(names[1].startswith("2020-01-01_report_") and names[1] != names[0], names)
    eq(names, [os.path.basename(p["dest"]) for p in aw.plan_type_views(domain_dir, rows)], "planner not stable")


# ====================================================================
#  Tests: end-to-end synthetic runs
# ====================================================================

def run_quiet(fn, *args):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        result = fn(*args)
    return result, buf.getvalue()


def store_snapshot(domain_dir):
    rows = read_csv(os.path.join(domain_dir, aw.DB_CSV))
    return {r["store_path"]: r["sha256"] for r in rows}


def dashboard_links(path):
    class P(html.parser.HTMLParser):
        def __init__(self):
            super().__init__()
            self.links = []

        def handle_starttag(self, tag, attrs):
            if tag == "a":
                self.links.append(dict(attrs).get("href", ""))
    p = P()
    p.feed(open(path, encoding="utf-8").read())
    return p.links


@test("e2e: first run downloads, deduplicates, builds views, reports and dashboard")
def t_e2e_first(ctx):
    build_site(ctx.net)
    answers_first_run(ctx)
    _, out = run_quiet(aw.mode_download)
    d = ctx.archive()
    rows = read_csv(os.path.join(d, aw.DB_CSV))
    eq(len(rows), len(ctx.net.captures), "db rows")
    eq(ctx.net.count(r"/web/\d+id_/"), len(ctx.net.captures), "one playback request per capture")
    for r in rows:
        store = os.path.join(d, r["store_path"])
        eq(sha256_file(store), r["sha256"], f"store {r['store_path']}")
    check(not os.path.exists(os.path.join(d, aw.FAILED_CSV)), "unexpected failures:\n" + out[-2000:])
    # Offline views
    latest = os.path.join(d, aw.DIR_LATEST, "example.com", "index.html")
    check(os.path.isfile(latest))
    check("Example v2" in open(latest, encoding="utf-8").read(), "latest view is not the newest capture")
    gz_view = os.path.join(d, aw.DIR_LATEST, "example.com", "gz.html")
    check(open(gz_view, "rb").read(2) != b"\x1f\x8b", "gzip-wrapped page not decoded in view")
    docs = sorted(os.listdir(os.path.join(d, aw.DIR_DOCS, "pdf")))
    eq(len(docs), 2, f"documents: {docs}")
    # Reports
    for name in ("DASHBOARD.html", "change_timeline.txt", "contacts.txt", "removed_pages.txt"):
        check(os.path.isfile(os.path.join(d, aw.DIR_REPORTS, name)), f"missing report {name}")
    check("Removed pages found: 1" in open(os.path.join(d, aw.DIR_REPORTS, "removed_pages.txt"), encoding="utf-8").read())
    check("press@acme-test.org" in open(os.path.join(d, aw.DIR_REPORTS, "contacts.txt"), encoding="utf-8").read(),
          "contact scanner missed the e-mail")
    meta = open(os.path.join(d, aw.DIR_REPORTS, "document_metadata.txt"), encoding="utf-8").read()
    check("Alice Example" in meta and "Bob Example" in meta, "PDF authors not extracted")
    manifest = json.load(open(os.path.join(d, "MANIFEST.json"), encoding="utf-8"))
    eq(manifest["tool_version"], aw.TOOL_VERSION)
    eq(manifest["capture_count"], len(rows))


@test("e2e: dashboard is responsive, honest and every local link resolves")
def t_e2e_dashboard(ctx):
    build_site(ctx.net)
    answers_first_run(ctx)
    run_quiet(aw.mode_download)
    reports = os.path.join(ctx.archive(), aw.DIR_REPORTS)
    path = os.path.join(reports, "DASHBOARD.html")
    text = open(path, encoding="utf-8").read()
    check('name="viewport"' in text)
    check(f"VERSION {aw.TOOL_VERSION}" in text)
    broken = []
    for href in dashboard_links(path):
        if not href or href.startswith(("http:", "https:", "#", "mailto:")):
            continue
        target = os.path.normpath(os.path.join(reports, urllib.parse.unquote(href)))
        if not os.path.exists(target):
            broken.append(href)
    check(not broken, f"broken dashboard links: {broken}")
    # Collision: /docs/a/report.pdf and /docs/b/report.pdf share date and name.
    # The Documents table must link both, to two different existing files whose
    # bytes are the two different PDFs (one of them with the digest suffix).
    section = text.split("<h2>Documents</h2>", 1)[1].split("</table>", 1)[0]
    hrefs = re.findall(r'href="([^"]+)"', section)
    targets = [os.path.normpath(os.path.join(reports, urllib.parse.unquote(h))) for h in hrefs]
    eq(len(targets), 2, f"document links: {hrefs}")
    check(targets[0] != targets[1], "both documents link to the same file")
    bodies = {open(t, "rb").read() for t in targets}
    eq(bodies, {PDF_A, PDF_B}, "linked files are not the two different PDFs")
    names = sorted(os.path.basename(t) for t in targets)
    check(names[0] == "2020-01-01_report.pdf" and re.fullmatch(r"2020-01-01_report_[A-Za-z0-9]{6}\.pdf", names[1]),
          f"unexpected names: {names}")


@test("e2e: second run is offline-cheap (no playback downloads, nothing new)")
def t_e2e_rerun(ctx):
    build_site(ctx.net)
    answers_first_run(ctx)
    run_quiet(aw.mode_download)
    before = store_snapshot(ctx.archive())
    calls_before = ctx.net.count(r"/web/\d+id_/")
    ctx.inputs.push("example.com", "", "", "", "", "")    # last "" = do not rebuild
    _, out = run_quiet(aw.mode_download)
    check("up to date" in out, out[-1500:])
    eq(ctx.net.count(r"/web/\d+id_/"), calls_before, "rerun downloaded files again")
    eq(store_snapshot(ctx.archive()), before)
    eq(ctx.inputs.queue, [], "prompts changed")


@test("e2e: deleted store file is restored, others are reused")
def t_e2e_restore(ctx):
    build_site(ctx.net)
    answers_first_run(ctx)
    run_quiet(aw.mode_download)
    d = ctx.archive()
    rows = read_csv(os.path.join(d, aw.DB_CSV))
    victim = next(r for r in rows if r["original_url"].endswith(".png"))
    os.remove(os.path.join(d, victim["store_path"]))
    calls_before = ctx.net.count(r"/web/\d+id_/")
    ctx.inputs.push("example.com", "", "", "", "", "")
    run_quiet(aw.mode_download)
    eq(ctx.net.count(r"/web/\d+id_/") - calls_before, 1, "exactly one file re-downloaded")
    eq(sha256_file(os.path.join(d, victim["store_path"])), victim["sha256"])


@test("e2e: digest mismatch -> permanent queue entry, skipped next time without a prompt")
def t_e2e_permanent(ctx):
    build_site(ctx.net)
    ctx.net.playback_body_override[("http://example.com/style.css", "20200101000000")] = b"tampered"
    answers_first_run(ctx)
    run_quiet(aw.mode_download)
    d = ctx.archive()
    queue = read_csv(os.path.join(d, aw.FAILED_CSV))
    eq(len(queue), 1)
    check(aw.failed_row_is_permanent(queue[0]))
    calls_before = ctx.net.count(r"/web/\d+id_/")
    ctx.inputs.push("example.com", "", "", "", "", "")   # no retry prompt expected
    _, out = run_quiet(aw.mode_download)
    eq(ctx.net.count(r"/web/\d+id_/"), calls_before, "permanent failure was retried")
    check("permanent" in out.lower())
    eq(len(read_csv(os.path.join(d, aw.FAILED_CSV))), 1, "permanent row lost")


@test("e2e: transient failure is offered for retry and recovered")
def t_e2e_transient(ctx):
    build_site(ctx.net)
    target = "/web/20200101000000id_/http://example.com/img/logo.png"
    ctx.net.overrides.append(lambda url, p: http_error(url, 503) if target in url else None)
    answers_first_run(ctx)
    run_quiet(aw.mode_download)
    d = ctx.archive()
    queue = read_csv(os.path.join(d, aw.FAILED_CSV))
    eq(len(queue), 1)
    check(not aw.failed_row_is_permanent(queue[0]))
    ctx.net.overrides.clear()
    ctx.inputs.push("example.com", "y", "", "", "", "", "")   # y = retry now; last = no rebuild
    _, out = run_quiet(aw.mode_download)
    check(not os.path.exists(os.path.join(d, aw.FAILED_CSV)), "queue not cleared:\n" + out[-1500:])
    rows = read_csv(os.path.join(d, aw.DB_CSV))
    check(any(r["original_url"].endswith("logo.png") for r in rows))


@test("e2e: failed status-history query shows Unknown, not 0")
def t_e2e_removed_unknown(ctx):
    build_site(ctx.net)
    ctx.net.overrides.append(
        lambda url, p: http_error(url, 503) if p.get("fl") == "original,timestamp,statuscode" else None)
    answers_first_run(ctx)
    run_quiet(aw.mode_download)
    reports = os.path.join(ctx.archive(), aw.DIR_REPORTS)
    text = open(os.path.join(reports, "removed_pages.txt"), encoding="utf-8").read()
    check("NOT AVAILABLE" in text)
    eq(aw.read_removed_pages_metric(text), None)
    dash = open(os.path.join(reports, "DASHBOARD.html"), encoding="utf-8").read()
    check(re.search(r'num unknown">Unknown</div><div class="lbl">removed pages', dash), "dashboard shows a number")


@test("removed pages: history pagination and partial result")
def t_removed_pages(ctx):
    pages = {None: b"http://e.com/a 2019 200\n\nK1\n", "K1": b"http://e.com/a 2020 404\n"}
    ctx.net.overrides.append(lambda url, p: FakeResponse(pages[p.get("resumeKey")]))
    os.makedirs(ctx.archive())
    res, _ = run_quiet(aw.report_deleted_pages, "e.com", ctx.archive())
    eq(len(res["deleted"]), 1, "404 on page 2 not seen")
    check(res["complete"])
    eq(aw.removed_pages_metric(res), 1)
    pages["K1"] = None
    ctx.net.overrides[:] = [lambda url, p: (http_error(url, 503) if p.get("resumeKey")
                                            else FakeResponse(pages[None]))]
    res, _ = run_quiet(aw.report_deleted_pages, "e.com", ctx.archive())
    check(res["known"] and not res["complete"])
    eq(aw.removed_pages_metric(res), "0+")
    text = open(os.path.join(ctx.archive(), aw.DIR_REPORTS, "removed_pages.txt"), encoding="utf-8").read()
    eq(aw.read_removed_pages_metric(text), "0+")


@test("e2e: verify detects a modified store file; reports mode works offline")
def t_e2e_verify(ctx):
    build_site(ctx.net)
    answers_first_run(ctx)
    run_quiet(aw.mode_download)
    d = ctx.archive()
    rows = read_csv(os.path.join(d, aw.DB_CSV))
    victim = next(r for r in rows if r["original_url"].endswith(".css"))
    with open(os.path.join(d, victim["store_path"]), "ab") as f:
        f.write(b"/* changed */")
    ctx.inputs.push(d)
    _, out = run_quiet(aw.mode_verify)
    report = open(os.path.join(d, aw.DIR_REPORTS, "integrity_check.txt"), encoding="utf-8").read()
    check("MODIFIED: http://example.com/style.css" in report, report)
    calls = len(ctx.net.calls)
    ctx.inputs.push(d)
    run_quiet(aw.mode_reports)
    eq(len(ctx.net.calls), calls, "option 02 used the network")


@test("e2e: menu loop returns to the menu after an action and after an error")
def t_menu_loop(ctx):
    calls = []
    saved = dict(aw.MODE_HANDLERS)
    aw.MODE_HANDLERS["verify"] = lambda: calls.append("verify")

    def boom():
        calls.append("reports")
        raise RuntimeError("synthetic failure")
    aw.MODE_HANDLERS["reports"] = boom
    ctx.inputs.push("3", "", "2", "0", "4")
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
            aw.main()
    finally:
        aw.MODE_HANDLERS.clear()
        aw.MODE_HANDLERS.update(saved)
    eq(calls, ["verify", "reports"])
    eq(ctx.inputs.queue, [])


@test("safety: the original 2.6.0 folder and file names are unchanged")
def t_layout_constants(ctx):
    eq((aw.DIR_REPORTS, aw.DIR_LATEST, aw.DIR_DOCS, aw.DIR_PHOTOS, aw.DIR_VERSIONS, aw.DIR_STORE),
       ("00_REPORTS", "01_LATEST_SITE", "02_DOCUMENTS", "03_PHOTOS", "04_VERSIONS", "_store"))
    eq((aw.DB_CSV, aw.FAILED_CSV, aw.LOG_FILE), ("_database.csv", "_failed_downloads.csv", "_q2.log"))
    eq(aw.DB_HEADER, ["digest", "original_url", "timestamp", "mimetype", "statuscode",
                      "size_bytes", "sha256", "store_path", "first_seen"])


# ====================================================================
#  Tests: partial CDX search is never reported as "up to date"
# ====================================================================

def _first_run_path_scope(ctx):
    """Full first run of example.com/docs/ (exact + prefix queries both succeed)."""
    ctx.inputs.push("example.com/docs/", "", "", "", "", "")
    run_quiet(aw.mode_download)


def _log_text(ctx):
    path = os.path.join(ctx.archive(), aw.LOG_FILE)
    return open(path, encoding="utf-8").read() if os.path.exists(path) else ""


@test("partial cdx: complete search with nothing new says 'up to date'")
def t_partial_complete(ctx):
    build_site(ctx.net)
    _first_run_path_scope(ctx)
    ctx.inputs.push(ctx.archive(), "", "", "", "", "")
    _, out = run_quiet(aw.mode_download)
    check("Nothing new: the archive is up to date" in out, out[-1200:])


@test("partial cdx: partial search with nothing new is NOT 'up to date'")
def t_partial_no_new(ctx):
    build_site(ctx.net)
    _first_run_path_scope(ctx)
    # rerun: the exact query works, the prefix query (the docs) fails
    ctx.net.overrides.append(lambda url, p: http_error(url, 503)
                             if p.get("matchType") == "prefix" and p.get("fl") != "original,timestamp,statuscode"
                             else None)
    # exact URL example.com/docs/ itself has no capture -> exact returns nothing;
    # add one so the partial search still returns a known record
    ctx.net.add("http://example.com/docs/", "20200101000000", "<html>docs index</html>")
    ctx.inputs.push(ctx.archive(), "", "", "", "", "", "")
    _, out = run_quiet(aw.mode_download)
    check("up to date" not in out, "partial search reported as up to date:\n" + out[-1500:])
    check("Wayback search was incomplete" in out or "search incomplete" in out, out[-1500:])
    check(re.search(r"Wayback search\s+PARTIAL", out), "summary does not mark the search as partial")
    check("partial=True" in _log_text(ctx), "log still says partial=False")


@test("partial cdx: partial search with records is marked partial in result, log and summary")
def t_partial_with_records(ctx):
    build_site(ctx.net)

    def page2_fails(url, p):
        if "/cdx/" in url and p.get("fl") != "original,timestamp,statuscode":
            if p.get("resumeKey"):
                return http_error(url, 503)
            lines = ctx.net.cdx_lines(p)
            return FakeResponse(("\n".join(lines[:4]) + "\n\nNEXTPAGE\n").encode())
        return None
    ctx.net.overrides.append(page2_fails)
    with contextlib.redirect_stdout(io.StringIO()):
        records, used, status = aw.fetch_cdx_records("example.com", "", "", ctx.tmp)
    eq(len(records), 4)
    eq(status["state"], "partial")
    eq(status["errors"], ["503"])
    answers_first_run(ctx)
    _, out = run_quiet(aw.mode_download)
    check(re.search(r"Wayback search\s+PARTIAL", out), out[-1500:])
    check("Update finished without download failures" not in out, "partial run reported as clean")
    check("partial=True" in _log_text(ctx))


@test("partial cdx: a fully failed search returns 'failed' and downloads nothing")
def t_partial_failed(ctx):
    build_site(ctx.net)
    ctx.net.overrides.append(lambda url, p: http_error(url, 503) if "/cdx/" in url else None)
    with contextlib.redirect_stdout(io.StringIO()):
        records, used, status = aw.fetch_cdx_records("example.com", "", "", ctx.tmp)
    eq((records, status["state"]), ([], "failed"))
    answers_first_run(ctx)
    ctx.inputs.queue.pop()        # no "Start downloading?" prompt is expected
    _, out = run_quiet(aw.mode_download)
    check("up to date" not in out and "not proof" in out or "could not be determined" in out, out[-800:])
    eq(ctx.net.count(r"/web/\d+id_/"), 0, "downloads after a failed search")


# ====================================================================
#  Tests: Ctrl+C summary and interrupted rows
# ====================================================================

@test("ctrl+c: summary block after Ctrl+C; interrupted rows are marked, not 'failed'")
def t_ctrlc_summary(ctx):
    build_site(ctx.net)
    domain_dir = ctx.archive()
    os.makedirs(domain_dir)
    real_wait = aw.wait
    state = {"n": 0}

    def interrupting_wait(*a, **k):
        state["n"] += 1
        if state["n"] >= 2:
            raise KeyboardInterrupt
        return real_wait(*a, **k)
    slow = {"on": True}
    ctx.net.overrides.append(lambda url, p: (time.sleep(0.3) or None) if slow["on"] and "/web/" in url else None)
    aw.wait = interrupting_wait
    aw.MAX_WORKERS = 2
    out = ""
    try:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            try:
                aw.run_downloads(_records_for(ctx.net), domain_dir, {}, requeue_unfinished=True)
                raise AssertionError("KeyboardInterrupt was swallowed")
            except KeyboardInterrupt:
                pass
        out = buf.getvalue()
    finally:
        aw.wait = real_wait
    check("Download stopped by user" in out, out)
    m = re.search(r"Download stopped by user: new (\d+) \| reused (\d+) \| failed (\d+)", out)
    check(m, out)
    done = int(m.group(1))
    m2 = re.search(r"interrupted\s+(\d+) in progress", out)
    m3 = re.search(r"not started\s+(\d+)", out)
    check(m2 and m3, out)
    db = read_csv(os.path.join(domain_dir, aw.DB_CSV)) if os.path.exists(os.path.join(domain_dir, aw.DB_CSV)) else []
    eq(len(db), done, "summary 'new' must equal saved database rows")
    queue = read_csv(os.path.join(domain_dir, aw.FAILED_CSV))
    eq(len(queue), int(m2.group(1)) + int(m3.group(1)), "queue = interrupted + not started")
    check(all(aw.failed_row_is_interrupted(r) for r in queue), [r["reason"] for r in queue])
    check(all(not aw.failed_row_is_permanent(r) for r in queue))
    check(re.search(r"retry queue\s+%d \(interrupted %d" % (len(queue), len(queue)), out), out)
    # next run: the prompt says these were stopped by Ctrl+C, not network failures
    slow["on"] = False
    ctx.inputs.push("example.com", "y", "", "", "", "", "")
    _, out2 = run_quiet(aw.mode_download)
    prompt = [p for p in ctx.inputs.prompts if "Retry them now" in p]
    check(prompt and "stopped by Ctrl+C" in prompt[-1] and "failed temporarily" not in prompt[-1], prompt)
    check(not os.path.exists(os.path.join(domain_dir, aw.FAILED_CSV)), "queue not cleared after retry")


# ====================================================================
#  Tests: removed-page history limit
# ====================================================================

@test("removed pages: 20-page limit is reported as incomplete and keeps the previous complete report")
def t_removed_limit(ctx):
    os.makedirs(ctx.archive())
    d = ctx.archive()
    rep = os.path.join(d, aw.DIR_REPORTS, "removed_pages.txt")
    # 1) a complete run with one removed page
    ctx.net.overrides.append(lambda url, p: FakeResponse(b"http://e.com/gone 2019 200\nhttp://e.com/gone 2020 404\n"))
    res, _ = run_quiet(aw.report_deleted_pages, "e.com", d)
    eq(aw.removed_pages_metric(res), 1)
    check("Result: complete" in open(rep, encoding="utf-8").read())
    # 2) a later run that hits the page limit
    calls = {"n": 0}

    def endless(url, p):
        calls["n"] += 1
        k = int(p.get("resumeKey", "0"))
        return FakeResponse(f"http://e.com/p{k} 2019 200\n\n{k + 1}\n".encode())
    ctx.net.overrides[:] = [endless]
    res, out = run_quiet(aw.report_deleted_pages, "e.com", d)
    eq(calls["n"], aw.STATUS_HISTORY_MAX_PAGES)
    check(res["known"] and not res["complete"])
    eq(aw.removed_pages_metric(res), "0+")
    text = open(rep, encoding="utf-8").read()
    check("history stopped after 20 pages (up to 2,000,000 rows); result is incomplete" in text, text[:400])
    check("history stopped after 20 pages" in out, out)
    eq(aw.read_removed_pages_metric(text), "0+")
    check("Previous COMPLETE report" in text and "http://e.com/gone" in text,
          "earlier complete report was overwritten without a trace")


# ====================================================================
#  Tests: a real 2.6.0-format archive (fixture built by the 2.6.0 code)
# ====================================================================

FIXTURE_ZIP = os.path.join(HERE, "selftest_fixtures", "archive_2.6.0_example.com.zip")


def _unpack_fixture(ctx):
    import zipfile
    d = ctx.archive()
    os.makedirs(d)
    with zipfile.ZipFile(FIXTURE_ZIP) as z:
        z.extractall(d)
    os.remove(os.path.join(d, "FIXTURE_INFO.json"))
    return d


@test("fixture 2.6.0: verify, update with queue retry, restore, reports - originals untouched")
def t_fixture_260(ctx):
    check(os.path.isfile(FIXTURE_ZIP), "fixture missing: " + FIXTURE_ZIP)
    build_site(ctx.net)
    d = _unpack_fixture(ctx)
    manifest = json.load(open(os.path.join(d, "MANIFEST.json"), encoding="utf-8"))
    eq(manifest["tool_version"], "2.6.0", "fixture version")
    header = next(csv.reader(open(os.path.join(d, aw.DB_CSV), encoding="utf-8-sig")))
    eq(header, aw.DB_HEADER, "2.6.0 database header")
    store0 = store_snapshot(d)
    stored = {}
    for p in store0:
        stored[p] = sha256_file(os.path.join(d, p))
    # option 03 offline
    ctx.inputs.push(d)
    run_quiet(aw.mode_verify)
    rep = open(os.path.join(d, aw.DIR_REPORTS, "integrity_check.txt"), encoding="utf-8").read()
    check(re.search(r"missing: 0 \| SHA-256 changed: 0", rep), rep[:300])
    eq(len(ctx.net.calls), 0, "verify used the network")
    # option 01: 2.6.0 queue has 1 transient + 1 permanent; retry the transient one
    ctx.inputs.push(d, "y", "", "", "", "", "")
    _, out = run_quiet(aw.mode_download)
    check("failed temporarily" in " ".join(ctx.inputs.prompts), ctx.inputs.prompts)
    eq(ctx.net.count(r"logo\.png"), 1, "transient row from 2.6.0 queue not retried once")
    eq(ctx.net.count(r"/web/\d+id_/http://example\.com/style\.css"), 0, "permanent 2.6.0 row was retried")
    queue = read_csv(os.path.join(d, aw.FAILED_CSV))
    eq([r["original_url"] for r in queue], ["http://example.com/style.css"])
    for p, h in stored.items():
        eq(sha256_file(os.path.join(d, p)), h, f"original store file changed: {p}")
    # delete one original and restore it
    victim = next(p for p in stored if os.path.isfile(os.path.join(d, p)))
    os.remove(os.path.join(d, victim))
    before = ctx.net.count(r"/web/\d+id_/")
    ctx.inputs.push(d, "", "", "", "", "")
    run_quiet(aw.mode_download)
    eq(ctx.net.count(r"/web/\d+id_/") - before, 1, "restore should download exactly one file")
    eq(sha256_file(os.path.join(d, victim)), stored[victim], "restored bytes differ")
    # option 02 offline: dashboard links resolve
    calls = len(ctx.net.calls)
    ctx.inputs.push(d)
    run_quiet(aw.mode_reports)
    eq(len(ctx.net.calls), calls, "reports used the network")
    reports = os.path.join(d, aw.DIR_REPORTS)
    bad = [h for h in dashboard_links(os.path.join(reports, "DASHBOARD.html"))
           if h and not h.startswith(("http", "#", "mailto"))
           and not os.path.exists(os.path.join(reports, urllib.parse.unquote(h)))]
    check(not bad, bad)
    check(os.listdir(os.path.join(d, aw.DIR_DOCS, "pdf")), "documents not rebuilt from 2.6.0 archive")
    check(os.listdir(os.path.join(d, aw.DIR_PHOTOS)), "photos not rebuilt from 2.6.0 archive")


# ====================================================================
#  Tests: URL-path scope (target_url)
# ====================================================================

@test("path scope: example.com/docs/ downloads only that path and keeps the scope on update")
def t_target_url(ctx):
    build_site(ctx.net)
    ctx.inputs.push("example.com/docs/", "", "", "", "", "")
    run_quiet(aw.mode_download)
    d = ctx.archive()
    rows = read_csv(os.path.join(d, aw.DB_CSV))
    eq(sorted(r["original_url"] for r in rows),
       ["http://example.com/docs/a/report.pdf", "http://example.com/docs/b/report.pdf"])
    manifest = json.load(open(os.path.join(d, "MANIFEST.json"), encoding="utf-8"))
    eq(manifest["search_scope"], {"type": "path", "url": "example.com/docs/"})
    params = cdx_search_params(ctx.net)
    eq({(q.get("url"), q.get("matchType", "exact")) for q in params},
       {("example.com/docs/", "exact"), ("example.com/docs/", "prefix")})
    check(not any(q.get("matchType") in ("domain", "host") for q in params), "host was scanned")
    # update through the archive folder: the saved path scope is reused
    ctx.net.calls.clear()
    ctx.inputs.push(d, "", "", "", "", "")
    _, out = run_quiet(aw.mode_download)
    check("Saved search scope: URL path only" in out, out[:600])
    check(all(q.get("url") == "example.com/docs/" for q in cdx_search_params(ctx.net)))


# ====================================================================
#  Tests: process mode for CDX (2.6.3) - real helper processes, local server
# ====================================================================
#
# The synthetic Wayback above lives inside this process, so the helper process
# cannot see it. These tests start a real HTTP server on 127.0.0.1 and point
# CDX_ENDPOINT at it: the helper process makes real socket connections, but
# only to this local server. Nothing goes to the internet.

import http.server
import logging
import socketserver
import subprocess
import threading
import _thread


class _LocalCdx:
    """Tiny CDX server on 127.0.0.1 whose behaviour each test chooses."""

    def __init__(self):
        self.behaviour = lambda handler, params: handler._send(200, b"")
        self.requests = 0
        self.stop = threading.Event()
        owner = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                owner.requests += 1
                params = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
                try:
                    owner.behaviour(self, params)
                except (ConnectionError, OSError):
                    pass

            def _send(self, code, body, headers=None):
                self.send_response(code)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.endpoint = f"http://127.0.0.1:{self.server.server_address[1]}/cdx/search/cdx"

    def close(self):
        self.stop.set()
        self.server.shutdown()
        self.server.server_close()


def _cdx_lines(n, prefix="http://e.com/p"):
    return "".join(f"{prefix}{i} 2020010100000{i % 10} AAAA{i} text/html 200 10\n" for i in range(n)).encode()


@contextlib.contextmanager
def process_mode(ctx):
    srv = _LocalCdx()
    tmp_root = os.path.join(ctx.tmp, "cdx_tmp")
    os.makedirs(tmp_root)
    aw.CDX_FETCH_MODE = "process"
    aw.CDX_ENDPOINT = srv.endpoint
    aw.CDX_TEMP_ROOT = tmp_root
    records = []

    class ListHandler(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())
    handler = ListHandler()
    aw.LOGGER.addHandler(handler)
    aw.LOGGER.setLevel(logging.DEBUG)
    try:
        yield srv, tmp_root, records
    finally:
        aw.LOGGER.removeHandler(handler)
        srv.close()


def _process_alive(pid):
    if os.name == "nt":
        import ctypes
        k32 = ctypes.windll.kernel32
        h = k32.OpenProcess(0x00100000 | 0x1000, False, pid)   # SYNCHRONIZE | QUERY_LIMITED_INFORMATION
        if not h:
            return False
        try:
            return k32.WaitForSingleObject(h, 0) != 0          # 0 = signalled = exited
        finally:
            k32.CloseHandle(h)
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def _timing_entries(records):
    out = []
    for m in records:
        if m.startswith("CDX_TIMING "):
            out.append(json.loads(m[len("CDX_TIMING "):]))
    return out


def _search_url():
    return aw.build_cdx_url("e.com", "", "", "domain")


@test("process cdx: HTTP 200 parsed in the parent; helper gone, temp removed, timing logged")
def t_proc_200(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: h._send(200, _cdx_lines(25) + b"\nNEXTKEY\n")
        records, key = aw.fetch_cdx_page(_search_url(), show_status=False,
                                         log_ctx={"kind": "search", "match": "domain", "page": 1, "attempt": 1})
        eq(len(records), 25)
        eq(key, "NEXTKEY")
        eq(os.listdir(tmp_root), [], "temp files left")
        eq(aw._CDX_ACTIVE["process"], None)
        entries = _timing_entries(logs)
        check(entries and entries[-1]["outcome"] == "ok" and entries[-1]["rows"] == 25
              and entries[-1]["http"] == 200 and entries[-1]["mode"] == "process", entries)
        check(all("e.com" not in m for m in logs if m.startswith("CDX_TIMING")), "URL leaked into timing log")
        check(entries[-1]["ttfb_s"] is not None and entries[-1]["total_s"] is not None, entries[-1])


@test("process cdx: HTTP 404 and HTTP 503-then-200 keep the old retry behaviour")
def t_proc_404_503(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: h._send(404, b"not found")
        with contextlib.redirect_stdout(io.StringIO()):
            records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
        eq((records, err), ([], "404"))
        eq(srv.requests, 1, "404 must not be retried")
        state = {"n": 0}

        def flaky(h, p):
            state["n"] += 1
            if state["n"] == 1:
                h._send(503, b"busy")
            else:
                h._send(200, _cdx_lines(3))
        srv.behaviour = flaky
        srv.requests = 0
        with contextlib.redirect_stdout(io.StringIO()):
            records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
        eq((len(records), err, srv.requests), (3, None, 2))
        eq(os.listdir(tmp_root), [])


@test("process cdx: HTTP 429 with Retry-After activates the shared cooldown, no retry")
def t_proc_429(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: h._send(429, b"slow down", {"Retry-After": "7"})
        with contextlib.redirect_stdout(io.StringIO()):
            records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
        eq((records, err, srv.requests), ([], "429", 1))
        rem = aw.THROTTLE.remaining()
        check(5 < rem <= 7.5, f"cooldown from Retry-After: {rem}")
        check(_timing_entries(logs)[-1]["http"] == 429)


@test("process cdx: 50 MB response goes through the temp file, not the pipe")
def t_proc_big(ctx):
    line = b"http://e.com/a 20200101000000 AAAA text/html 200 10\n"
    n = (50 * 1024 * 1024) // len(line) + 1
    payload = line * n
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: h._send(200, payload)
        t0 = time.monotonic()
        records, _ = aw.fetch_cdx_page(_search_url(), show_status=False)
        eq(len(records), n)
        check(time.monotonic() - t0 < 60, "50 MB took too long")
        eq(os.listdir(tmp_root), [])


@test("process cdx: Ctrl+C during a slow answer stops at once; helper killed; retry works")
def t_proc_cancel(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        def slow(h, p):
            srv.stop.wait(30)
            h._send(200, _cdx_lines(2))
        srv.behaviour = slow
        seen = {}

        def remember_pid():
            for _ in range(200):
                proc = aw._CDX_ACTIVE["process"]
                if proc is not None and proc.pid:
                    seen["pid"] = proc.pid
                    return
                time.sleep(0.05)
        threading.Thread(target=remember_pid, daemon=True).start()
        timer = threading.Timer(2.0, _thread.interrupt_main)
        timer.start()
        t0 = time.monotonic()
        try:
            aw.fetch_cdx_page(_search_url(), show_status=False)
            raise AssertionError("request was not interrupted")
        except KeyboardInterrupt:
            pass
        elapsed = time.monotonic() - t0
        check(elapsed < 2.0 + 1.5 + aw.CDX_CHILD_STOP_WAIT, f"cancel took {elapsed:.1f}s")
        check("pid" in seen, "helper pid not observed")
        check(not _process_alive(seen["pid"]), "helper process still running after Ctrl+C")
        eq(os.listdir(tmp_root), [], "temp files left after Ctrl+C")
        check(_timing_entries(logs)[-1]["outcome"] == "cancelled")
        # the same operation works again afterwards
        srv.behaviour = lambda h, p: h._send(200, _cdx_lines(4))
        records, _ = aw.fetch_cdx_page(_search_url(), show_status=False)
        eq(len(records), 4)


@test("process cdx: per-read timeout is reported as TIMEOUT, not as 'no captures'")
def t_proc_timeout(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        aw.CDX_REQUEST_TIMEOUT = 1.5
        srv.behaviour = lambda h, p: (srv.stop.wait(8), h._send(200, b""))
        t0 = time.monotonic()
        with contextlib.redirect_stdout(io.StringIO()) as out:
            records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
        eq((records, err), ([], "TIMEOUT"))
        check(time.monotonic() - t0 < 2 * (1.5 + 3) + aw.CDX_RETRY_DELAY + 5, "timeout handling too slow")
        eq(srv.requests, 2, "a timeout is retried once")
        check(_timing_entries(logs)[-1]["outcome"] == "timeout")


@test("process cdx: total-time limit stops an answer that keeps trickling")
def t_proc_wall_limit(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        saved = aw.CDX_WALL_LIMIT
        aw.CDX_WALL_LIMIT = 2

        def trickle(h, p):
            h.send_response(200)
            h.end_headers()
            for _ in range(40):
                if srv.stop.is_set():
                    return
                h.wfile.write(b"http://e.com/a 20200101000000 A text/html 200 1\n")
                h.wfile.flush()
                time.sleep(0.2)
        srv.behaviour = trickle
        try:
            t0 = time.monotonic()
            try:
                aw.fetch_cdx_page(_search_url(), show_status=False)
                raise AssertionError("wall limit not enforced")
            except TimeoutError:
                pass
            check(time.monotonic() - t0 < 2 + 1 + aw.CDX_CHILD_STOP_WAIT + 2)
            eq(os.listdir(tmp_root), [])
        finally:
            aw.CDX_WALL_LIMIT = saved


@test("process cdx: helper dying mid-request is a transient local error, not 'no data'")
def t_proc_child_death(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: (srv.stop.wait(20), h._send(200, b""))

        def killer():
            for _ in range(200):
                proc = aw._CDX_ACTIVE["process"]
                if proc is not None and proc.is_alive():
                    time.sleep(0.5)
                    proc.kill()
                    return
                time.sleep(0.05)
        aw.CDX_MAX_ATTEMPTS, saved = 1, aw.CDX_MAX_ATTEMPTS
        errors_before = aw.CIRCUIT_BREAKER._errors
        try:
            threading.Thread(target=killer, daemon=True).start()
            with contextlib.redirect_stdout(io.StringIO()) as out:
                records, err = aw.fetch_cdx_all_pages("e.com", "", "", "domain")
        finally:
            aw.CDX_MAX_ATTEMPTS = saved
        eq((records, err), ([], "NETWORK"))
        check("ended without a result" in out.getvalue(), out.getvalue())
        eq(aw.CIRCUIT_BREAKER._errors, errors_before, "local helper failure must not trip the circuit breaker")
        eq(os.listdir(tmp_root), [])
        check(_timing_entries(logs)[-1]["outcome"] == "helper_error")


@test("process cdx: pipe (IPC) failure and unreadable result file are local errors; cleanup holds")
def t_proc_ipc(ctx):
    import pickle
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: h._send(200, _cdx_lines(3))
        real_recv, real_read = aw._cdx_recv, aw._read_cdx_result_file

        def bad_recv(conn):
            conn.recv()
            raise pickle.UnpicklingError("synthetic IPC failure")
        aw._cdx_recv = bad_recv
        try:
            try:
                aw.fetch_cdx_page(_search_url(), show_status=False)
                raise AssertionError("IPC failure was ignored")
            except aw.CdxWorkerError as e:
                check("communication failed" in str(e), str(e))
        finally:
            aw._cdx_recv = real_recv
        eq(os.listdir(tmp_root), [])

        def bad_read(path, expected):
            raise PermissionError("synthetic read failure")
        aw._read_cdx_result_file = bad_read
        try:
            try:
                aw.fetch_cdx_page(_search_url(), show_status=False)
                raise AssertionError("file read failure was ignored")
            except aw.CdxWorkerError as e:
                check("could not read the CDX response file" in str(e), str(e))
        finally:
            aw._read_cdx_result_file = real_read
        eq(os.listdir(tmp_root), [])
        check(aw._CDX_ACTIVE["process"] is None)


@test("process cdx: helper exits by itself when the Q2 parent is killed hard")
def t_proc_parent_crash(ctx):
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: (srv.stop.wait(25), h._send(200, b""))
        probe = (
            "import sys, threading, time\n"
            f"sys.path.insert(0, {HERE!r})\n"
            "import archive_wayback as aw\n"
            f"aw.CDX_ENDPOINT = {srv.endpoint!r}\n"
            f"aw.CDX_TEMP_ROOT = {tmp_root!r}\n"
            "aw.REQUEST_PACER.interval = 0\n"
            "def report():\n"
            "    while aw._CDX_ACTIVE['process'] is None or not aw._CDX_ACTIVE['process'].pid:\n"
            "        time.sleep(0.05)\n"
            "    print('CHILD', aw._CDX_ACTIVE['process'].pid, flush=True)\n"
            "threading.Thread(target=report, daemon=True).start()\n"
            "if __name__ == '__main__':\n"
            "    aw.cdx_http_get(aw.build_cdx_url('e.com', '', '', 'domain'), 60)\n"
        )
        script = os.path.join(ctx.tmp, "crash_parent.py")
        with open(script, "w", encoding="utf-8") as f:
            f.write(probe)
        parent = subprocess.Popen([sys.executable, "-X", "utf8", script], stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True)
        try:
            line = ""
            t0 = time.monotonic()
            while time.monotonic() - t0 < 30 and not line.startswith("CHILD"):
                line = parent.stdout.readline().strip()
            check(line.startswith("CHILD"), "helper pid not reported: " + line)
            child_pid = int(line.split()[1])
            # the helper must really be waiting on the network before the parent dies,
            # otherwise this test would pass for the wrong reason
            t_wait = time.monotonic()
            while srv.requests < 1 and time.monotonic() - t_wait < 20:
                time.sleep(0.1)
            check(srv.requests >= 1, "helper never reached the server")
            time.sleep(1.0)
            check(_process_alive(child_pid), "helper not running before the crash")
            parent.kill()                       # hard kill: no finally blocks, no atexit
            parent.wait(10)
            t1 = time.monotonic()
            while _process_alive(child_pid) and time.monotonic() - t1 < 6:
                time.sleep(0.2)
            check(not _process_alive(child_pid), "orphaned helper still running 6 s after the parent died")
        finally:
            if parent.poll() is None:
                parent.kill()


@test("process cdx: Ctrl+C during an update leaves _store, CSV files and views untouched")
def t_proc_cancel_archive(ctx):
    build_site(ctx.net)
    answers_first_run(ctx)
    run_quiet(aw.mode_download)              # first run inline: a normal archive
    d = ctx.archive()

    def snapshot():
        out = {}
        for root, _, files in os.walk(d):
            for n in files:
                p = os.path.join(root, n)
                if n == aw.LOG_FILE:
                    continue
                out[os.path.relpath(p, d)] = sha256_file(p)
        return out
    before = snapshot()
    with process_mode(ctx) as (srv, tmp_root, logs):
        srv.behaviour = lambda h, p: (srv.stop.wait(25), h._send(200, b""))
        ctx.inputs.push(d, "", "", "", "")
        timer = threading.Timer(2.5, _thread.interrupt_main)
        timer.start()
        _, out = run_quiet(aw.run_mode, "download")
        check("Stopped by user" in out, out[-800:])
        time.sleep(1.0)                       # anything still running would write now
        eq(snapshot(), before, "archive changed after Ctrl+C")
        eq(os.listdir(tmp_root), [])
        check(aw._CDX_ACTIVE["process"] is None)


@test("process cdx: stale temp folders of a killed run are cleaned, others are left alone")
def t_proc_stale_temp(ctx):
    root = os.path.join(ctx.tmp, "tmp_root")
    os.makedirs(os.path.join(root, "q2cdx_old"))
    os.makedirs(os.path.join(root, "q2cdx_new"))
    os.makedirs(os.path.join(root, "someone_else_old"))
    old = time.time() - 7200
    os.utime(os.path.join(root, "q2cdx_old"), (old, old))
    os.utime(os.path.join(root, "someone_else_old"), (old, old))
    eq(aw._cleanup_stale_cdx_temp(root), 1)
    eq(sorted(os.listdir(root)), ["q2cdx_new", "someone_else_old"])


# ====================================================================
#  Runner
# ====================================================================

def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    verbose = "-v" in argv
    if "--list" in argv:
        for name, _ in TESTS:
            print(name)
        return 0
    pattern = None
    if "-k" in argv:
        i = argv.index("-k")
        pattern = argv[i + 1].lower() if i + 1 < len(argv) else ""
    selected = [(n, f) for n, f in TESTS if not pattern or pattern in n.lower()]

    if os.name == "nt":
        os.system("")
    print(paint("Q2 SELF-TEST", RED) + paint(f"  | target archive_wayback.py {aw.TOOL_VERSION} | "
                                            f"Python {sys.version.split()[0]} | {len(selected)} checks", DIM))
    print(paint("-" * 60, DIM))
    failures = []
    started = time.monotonic()
    for name, fn in selected:
        t0 = time.monotonic()
        captured = io.StringIO()
        try:
            with sandbox() as ctx, contextlib.redirect_stderr(captured):
                fn(ctx)
            status = paint("[ OK ]", GREEN)
        except Exception as e:
            status = paint("[FAIL]", RED)
            failures.append((name, e, traceback.format_exc(), captured.getvalue()))
        print(f"{status} {name} {paint(f'({time.monotonic() - t0:.2f}s)', DIM)}")
    print(paint("-" * 60, DIM))
    for name, err, tb, captured in failures:
        print(paint(f"FAIL: {name}", RED))
        print("  " + str(err).replace("\n", "\n  ")[:3000])
        if verbose:
            print(tb)
            if captured:
                print(paint("  captured stderr:", DIM))
                print(captured[-3000:])
    total = time.monotonic() - started
    summary = f"{len(selected) - len(failures)}/{len(selected)} passed in {total:.1f}s"
    print(paint(summary, GREEN if not failures else RED))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
