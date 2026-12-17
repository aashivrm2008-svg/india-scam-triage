from pathlib import Path
import sqlite3
from signals.feeds import DEFAULT_DB_PATH, refresh_text_feed

RAW_GH = "https://" + chr(46).join(["raw", "githubusercontent", "com"])

FEEDS = [
    (
        "openphish",
        f"{RAW_GH}/openphish/public_feed/refs/heads/main/feed.txt",
    ),
    (
        "phishing_database",
        f"{RAW_GH}/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE.txt",
    ),
]

def main() -> None:
    if Path(DEFAULT_DB_PATH).exists():
        Path(DEFAULT_DB_PATH).unlink()

    for source, url in FEEDS:
        try:
            count = refresh_text_feed(url, source=source, db_path=DEFAULT_DB_PATH, timeout=30.0)
            print(f"[ok] {source}: ingested {count} clean URL entries")
        except Exception as exc:
            print(f"[warn] {source} failed: {exc}")

    if Path(DEFAULT_DB_PATH).exists():
        with sqlite3.connect(DEFAULT_DB_PATH) as conn:
            total = conn.execute("SELECT COUNT(*) FROM feed_entries").fetchone()[0]
            sample = conn.execute(
                "SELECT source, host FROM feed_entries ORDER BY updated_at DESC LIMIT 5"
            ).fetchall()
        print(f"Total clean cached entries in {DEFAULT_DB_PATH}: {total}")
        for src, host in sample:
            print(f"  - [{src}] {host}")

if __name__ == "__main__":
    main()
