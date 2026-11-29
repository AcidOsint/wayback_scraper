# wayback_scraper Q2 (v2.6.3)

> **Q2** is a personal OSINT tool for downloading, preserving, and inspecting historical website captures from the Internet Archive's Wayback Machine. It discovers captures through the CDX API, verifies downloaded bytes, stores unique originals in a canonical local store, and builds an offline archive with dated versions, documents, photos, reports, and an HTML dashboard.

<img width="572" height="289" alt="изображение" src="https://github.com/user-attachments/assets/5631af4b-14be-41f7-8f07-1e25df8b69aa" />


## Features

- **No third-party dependencies:** uses the Python standard library; no `pip install` is required.
- **Wayback CDX discovery:** finds historical captures from the Internet Archive.
- **Flexible search scope:** enter a domain to search the domain and its subdomains, or enter a URL with a path to limit the search to that URL path and its descendants.
- **Live CLI progress:** displays the current stage, elapsed time and counters in an interactive terminal; downloads also show bytes, speed, retries and an ETA once there is enough data for an honest estimate. It falls back to simple start/finish messages when output is redirected. `NO_COLOR=1` disables colors.
- **Menu loop:** after an action, Q2 returns to the menu. Ctrl+C stops the current action, saves completed work, prints what was downloaded, interrupted and left in the retry queue, and returns to the menu. Downloads interrupted by Ctrl+C are marked `[INTERRUPTED]` in `_failed_downloads.csv` and are offered for retry separately from network failures.
- **Offline self-test:** `q2_selftest.py` checks CDX handling, downloads, recovery, the failure queue and the dashboard against a synthetic Wayback in a few seconds.
- **Cancellable CDX requests:** every Wayback CDX search and status-history request runs in a short-lived helper process, so Ctrl+C works immediately even while Wayback is slow to answer. The helper only downloads the answer into a temporary file outside the archive; Q2 itself checks and parses it. This makes Q2 responsive; it does not make Wayback faster or fix its errors.
- **Bounded CDX retries:** CDX searches use a 90-second network timeout (per read) plus a 15-minute limit for the whole answer, and at most one retry for transient failures. A failed CDX request is not treated as proof that no captures exist, and a partial search is never reported as "up to date".
- **Canonical original storage:** downloaded bytes are kept in `_store`; derived offline views are built separately.
- **Deduplicated storage:** a physical content object is stored once and can be referenced by multiple capture records.
- **Incremental updates and recovery:** reruns compare CDX results with the local archive and can restore missing or modified local files.
- **Integrity checks:** verifies Wayback digests, stored SHA-256 hashes, and supported file-structure markers.
- **GZIP-aware derived views:** GZIP-wrapped content can be decoded for usable offline copies while the original downloaded bytes remain in the canonical store.
- **Offline reconstruction:** creates a latest-site view, timestamped versions, document and photo collections, and rewrites supported links in archived HTML and CSS.
- **Reports and dashboard:** generates a change timeline, link graph, contact candidates, document metadata, photo EXIF data, sitemap/robots findings, removed-page information, and an HTML dashboard as applicable to the archive.
- **Manifest and logs:** records archive parameters and provides a local operation log.
- **Threaded downloads with throttling:** uses multiple workers while pacing requests to the archive service.

## Requirements

- Windows (the included `run.bat` launcher is for Windows)
- Python 3.9 or newer (developed and tested on 3.13; 3.9 syntax compatibility is checked by the self-test)
- Internet connection for Wayback searches and downloads
- No external Python packages

## Quick start

### 1. Install Python

Install Python 3.9 or newer and make sure `python` is available in `PATH`.

Check the installation:

```bash
python --version
```

### 2. Download the repository

```bash
git clone https://github.com/AcidOsint/wayback_scraper.git
cd wayback_scraper
```

### 3. Run Q2

On Windows, double-click `run.bat`, or run the script directly:

```bash
python archive_wayback.py
```

### 4. Create or update an archive

Choose **01 — DOWNLOAD / UPDATE WEBSITE ARCHIVE** and enter either:

- a domain, such as `example.com`, to search the full domain and its subdomains; or
- a full URL containing a path, such as `https://example.com/docs/`, to search that URL path and its descendants rather than the entire host; or
- the path to an existing archive directory to update that archive using its saved search scope.

You can optionally set a start date, end date, included file extensions, and excluded file extensions. Leave the date fields empty to use the earliest available captures through the present. Dates may be `YYYY`, `YYYYMM` or `YYYYMMDD` (a full 14-digit Wayback timestamp also works). A start date covers its whole period from the beginning and an end date to its end, exactly as Wayback CDX does: `20200101` to `2020` means 1 January 2020 through 31 December 2020. A start date after the end date is asked again, never swapped silently.

## Main menu

| Option | Action |
|---|---|
| **01** | Download a new archive or update an existing one. Builds the offline views and reports after processing captures. |
| **02** | Rebuild local reports and the HTML dashboard from an existing archive. This mode works offline and does not query Wayback. The removed-page report is preserved from the last online update; if it does not exist, the report explains that an online status-history query is required. |
| **03** | Verify the integrity of the files in an existing archive. |
| **04** | Exit. Every other option returns to this menu when it finishes. |

## Archive structure

A typical archive is stored under `downloads/`. Some category folders are created only when matching files exist.

```text
downloads/
└── example.com/
    ├── 00_REPORTS/
    ├── 01_LATEST_SITE/
    ├── 02_DOCUMENTS/          # when documents are present
    ├── 03_PHOTOS/             # when photos are present
    ├── 04_VERSIONS/
    ├── _store/
    ├── _database.csv
    ├── _failed_downloads.csv  # when failed downloads are recorded
    ├── _q2.log
    └── MANIFEST.json
```

- **`_store/`** — canonical storage of original downloaded bytes. Content objects are stored once and reused by the archive's derived views.
- **`_database.csv`** — one row per capture appearance (original URL and timestamp). Multiple rows can reference the same physical content object.
- **`_failed_downloads.csv`** — records failed downloads and their reasons. Permanent failures are deferred rather than retried automatically on every run.
- **`MANIFEST.json`** — records the archive's search scope, date range, filters, capture counts, storage totals, and tool version.
- **`_q2.log`** — operation log for the archive. Each CDX request adds one `CDX_TIMING` line (request kind, match type, page, attempt, outcome, HTTP code, time to first byte, total time, bytes, rows, timeout) without the URL, so real Wayback response times can be measured before changing timeouts.

## Reports

Reports are written to `00_REPORTS/`. Depending on the content available in an archive, the directory can include:

- `DASHBOARD.html` — local HTML overview with links to available archive sections and reports.
- `change_timeline.txt` — capture history grouped by URL.
- `single_capture_urls.txt` — URLs represented by a single capture.
- `link_graph.txt` — links found in archived HTML and CSS.
- `contacts.txt` and `contacts.csv` — detected email addresses, phone candidates, and social profiles.
- `document_metadata.txt` and `document_metadata.csv` — extracted document metadata.
- `photo_exif.txt` and `photo_exif.csv` — extracted photo EXIF and GPS metadata, when available.
- `sitemap_and_robots.txt` — findings from archived sitemap and robots files.
- `removed_pages.txt` — status-history findings from an online archive update, or an explanation when that analysis is not available.
- `integrity_check.txt` — results from the separate integrity-verification option.

Option 02 rebuilds reports that can be generated from local archive data. It does not contact Wayback; removed-page status history is therefore not refreshed by this option.

## Integrity and recovery

Q2 distinguishes between:

- new captures;
- captures already represented in the local database;
- missing or modified local content;
- transient download failures;
- permanent failures; and
- downloaded content that does not match the digest reported by Wayback.

The canonical store retains the original downloaded bytes. GZIP decoding used for offline views does not replace the stored original. A digest mismatch is rejected rather than silently accepted as the requested historical capture.

The integrity checker verifies stored hashes and performs supported structural checks. A matching checksum confirms that a local file has not changed since it was stored; it does not guarantee that the historical snapshot supplied by Wayback was itself complete or valid. Structural warnings can therefore remain for problematic upstream captures.

## Self-test

Run it after every change to `archive_wayback.py`:

```bash
python q2_selftest.py          # all checks, a few seconds
python q2_selftest.py -k cdx   # only checks whose name contains "cdx"
python q2_selftest.py -v       # show tracebacks for failures
```

or double-click `selftest.bat`. The self-test works in temporary folders with a synthetic Wayback Machine. It never touches `downloads/` and blocks real network connections. Exit code 0 means everything passed.

The checks cover:

- CDX parsing, pagination, retries, 429 and partial results;
- digest verification;
- the failure queue, including Ctrl+C and the summary printed after it;
- date ranges of different precision and the dates sent to CDX;
- ETA on first runs and on reruns where most files are reused;
- partial, failed and complete CDX searches;
- an archive created by Q2 2.6.0 (`selftest_fixtures/archive_2.6.0_example.com.zip`, generated by the 2.6.0 code) and a URL-path scope;
- a full first run, rerun and restore;
- offline views and dashboard links;
- removed-page reporting;
- integrity verification;
- the menu loop;
- Python 3.9 syntax compatibility;
- the CDX helper process against a local test server on 127.0.0.1: HTTP 200, 404, 429 with Retry-After, 503 with retry, a 50 MB answer, Ctrl+C during a slow answer, read timeout, total-time limit, a helper that dies, pipe and temporary-file errors, a parent killed hard, and an archive left untouched after Ctrl+C.

The process-mode checks start real helper processes and take about 25 seconds; the rest runs in a few seconds.

## Important notes and limitations

- **Using Q2 from your own Python script:** CDX requests start helper processes with the Windows `spawn` method, which re-imports your main script. Put your code under `if __name__ == "__main__":`, otherwise it runs again in every helper. Double-clicking `run.bat` or running `python archive_wayback.py` is not affected.
- If Q2 is killed from Task Manager, its CDX helper notices within about a second and exits; a leftover `q2cdx_*` temporary folder is removed automatically by the next run after one hour.

- **Archived pages are untrusted content.** Offline copies keep the original HTML, including scripts, and a browser runs them when you open a page. Open archives of hostile or unknown sites with care, for example in a separate browser profile with JavaScript disabled.
- Files in `02_DOCUMENTS`, `03_PHOTOS` and `04_VERSIONS` are hard links to `_store` when the drive supports it. Avoid editing them in place. If an editor saves into such a file, option 03 reports the stored original as modified, and option 01 can restore it.

- Q2 depends on the captures and metadata currently available through the Wayback Machine and its CDX service.
- Wayback may respond slowly, return HTTP errors such as 503 or 504, rate-limit requests, or fail to provide a stored capture. A CDX timeout or server error means the result is inconclusive; it does not prove that no capture exists.
- A capture listed by CDX is not a guarantee that the corresponding original bytes can still be retrieved successfully.
- Q2 rejects downloads whose bytes do not match the expected Wayback digest. It does not silently substitute a different capture.
- External resources on unrelated hosts are not automatically included in a domain-scoped archive.
- Large websites and long capture histories can take significant time to process, depending on Wayback availability and network conditions.

## License

MIT License. See [`LICENSE`](LICENSE) for the full license text.
