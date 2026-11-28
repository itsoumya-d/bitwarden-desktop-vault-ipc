#!/usr/bin/env python3
"""
scripts/watch.py - Daily automated watch for regulatory source integrity.

Checks official sources listed in sources.lock.json, computes SHA-256 hashes
of stripped text, and writes dated diff summaries when changes are detected.
Never crashes or exits non-zero on network errors.
"""

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


def strip_html(html_text: str) -> str:
    """Strips HTML tags, script/style blocks, and normalizes whitespace."""
    no_script = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html_text, flags=re.DOTALL | re.IGNORECASE)
    no_tags = re.sub(r"<[^>]+>", " ", no_script)
    normalized = re.sub(r"\s+", " ", no_tags).strip()
    return normalized


def fetch_url(url: str, timeout: int = 15) -> str:
    """Fetches text content from URL with realistic user-agent and safe timeouts."""
    if url.startswith("file://"):
        parsed = urllib.parse.urlparse(url)
        path = urllib.request.url2pathname(parsed.path)
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read()

    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "BitwardenVaultComplianceBot/1.0 (+https://github.com/itsoumya-d/bitwarden-desktop-vault-ipc)",
            "Accept": "text/html,application/xhtml+xml,text/plain"
        }
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        charset = resp.headers.get_content_charset() or "utf-8"
        raw = resp.read()
        return raw.decode(charset, errors="replace")


def compute_content_hash(text: str) -> str:
    """Computes SHA-256 hash of normalized text."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def run_watch(
    sources_path: str = "sources.lock.json",
    watch_dir: str = "watch",
    today_str: str | None = None,
    mock_fetcher=None
) -> list[dict]:
    """Runs watch cycle across all sources. Returns list of detected changes."""
    if today_str is None:
        today_str = datetime.date.today().isoformat()

    if not os.path.exists(sources_path):
        print(f"Warning: {sources_path} not found. Skipping watch cycle.")
        return []

    with open(sources_path, "r", encoding="utf-8") as f:
        sources_data = json.load(f)

    os.makedirs(watch_dir, exist_ok=True)
    latest_path = os.path.join(watch_dir, "latest.json")

    latest_data = {}
    if os.path.exists(latest_path):
        try:
            with open(latest_path, "r", encoding="utf-8") as f:
                latest_data = json.load(f)
        except Exception as e:
            print(f"Notice: Failed to read {latest_path}: {e}. Initializing fresh state.")
            latest_data = {}

    changes_detected = []

    for country, items in sources_data.items():
        country_dir = os.path.join(watch_dir, country)
        country_latest = latest_data.setdefault(country, {
            "last_checked": today_str,
            "sources": {}
        })
        country_latest["last_checked"] = today_str
        sources_map = country_latest.setdefault("sources", {})

        for item in items:
            url = item.get("source_url")
            if not url:
                continue

            authority = item.get("authority", "Official Regulator")
            existing = sources_map.get(url)

            try:
                if mock_fetcher:
                    raw_content = mock_fetcher(url)
                else:
                    raw_content = fetch_url(url)

                cleaned = strip_html(raw_content)
                new_hash = compute_content_hash(cleaned)

                if existing is None:
                    # Initial tracking record
                    sources_map[url] = {
                        "authority": authority,
                        "hash": new_hash,
                        "last_updated": item.get("retrieved_at", today_str)
                    }
                elif existing.get("hash") != new_hash:
                    old_hash = existing.get("hash", "unknown")
                    os.makedirs(country_dir, exist_ok=True)
                    change_file = os.path.join(country_dir, f"{today_str}.json")

                    change_record = {
                        "source_url": url,
                        "authority": authority,
                        "old_hash": old_hash,
                        "new_hash": new_hash,
                        "detected_at": today_str,
                        "diff_summary": f"Content hash changed from {old_hash[:8]} to {new_hash[:8]}"
                    }

                    # Append or write change record
                    records = []
                    if os.path.exists(change_file):
                        try:
                            with open(change_file, "r", encoding="utf-8") as cf:
                                existing_records = json.load(cf)
                                if isinstance(existing_records, list):
                                    records = existing_records
                                else:
                                    records = [existing_records]
                        except Exception:
                            records = []
                    records.append(change_record)

                    with open(change_file, "w", encoding="utf-8") as cf:
                        json.dump(records if len(records) > 1 else records[0], cf, indent=2)

                    sources_map[url] = {
                        "authority": authority,
                        "hash": new_hash,
                        "last_updated": today_str
                    }

                    changes_detected.append(change_record)
                    print(f"CHANGE DETECTED: [{country}] {authority} - {url}")

            except Exception as exc:
                print(f"Notice: Could not fetch {url}: {exc}. Will retry tomorrow.")

    with open(latest_path, "w", encoding="utf-8") as f:
        json.dump(latest_data, f, indent=2)

    return changes_detected


def main():
    parser = argparse.ArgumentParser(description="Daily regulatory source integrity watcher")
    parser.add_argument("--sources", default="sources.lock.json", help="Path to sources.lock.json")
    parser.add_argument("--watch-dir", default="watch", help="Directory for watch state files")
    parser.add_argument("--date", default=None, help="Override date string (YYYY-MM-DD)")
    args = parser.parse_args()

    try:
        changes = run_watch(sources_path=args.sources, watch_dir=args.watch_dir, today_str=args.date)
        print(f"Watch completed successfully. {len(changes)} source change(s) detected.")
        if "GITHUB_OUTPUT" in os.environ and os.path.exists(os.environ["GITHUB_OUTPUT"]):
            with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as gh_out:
                gh_out.write(f"changes_count={len(changes)}\n")
    except Exception as e:
        print(f"Notice: Watch execution encountered error: {e}. Exiting cleanly.")
    sys.exit(0)


if __name__ == "__main__":
    main()
