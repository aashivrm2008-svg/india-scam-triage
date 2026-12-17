from pathlib import Path
import sqlite3
import time
from urllib.parse import urlparse
from urllib.request import Request, urlopen

DEFAULT_DB_PATH = Path("data/threat_feeds.db")

def normalize_entry(raw_url: str) -> tuple[str, str]:
    candidate = raw_url.strip()
    if not candidate:
        return "", ""
    if "://" not in candidate:
        candidate = "https://" + candidate
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").rstrip(".").lower()
    except ValueError:
        return "", ""
    path = parsed.path or "/"
    normalized_url = f"{host}{path}".lower()
    return normalized_url, host

def init_db(db_path: Path = DEFAULT_DB_PATH) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS feed_entries (
                normalized_url TEXT PRIMARY KEY,
                host TEXT NOT NULL,
                source TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_feed_host ON feed_entries(host)"
        )

def ingest_lines(
    lines: list[str],
    source: str,
    db_path: Path = DEFAULT_DB_PATH,
) -> int:
    init_db(db_path)
    now = int(time.time())
    rows = []
    for line in lines:
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        if not cleaned.lower().startswith(("http://", "https://")):
            continue
        if any(ch in cleaned for ch in ("<", ">", '"', " ")):
            continue
        norm_url, host = normalize_entry(cleaned)
        if host and "." in host:
            rows.append((norm_url, host, source, now))

    with sqlite3.connect(db_path) as conn:
        conn.execute("DELETE FROM feed_entries WHERE source = ?", (source,))
        conn.executemany(
            """
            INSERT OR REPLACE INTO feed_entries (normalized_url, host, source, updated_at)
            VALUES (?, ?, ?, ?)
            """,
            rows,
        )
    return len(rows)

def refresh_text_feed(
    feed_url: str,
    source: str,
    db_path: Path = DEFAULT_DB_PATH,
    timeout: float = 10.0,
) -> int:
    req = Request(feed_url, headers={"User-Agent": "india-scam-triage/0.3"})
    with urlopen(req, timeout=timeout) as resp:
        text = resp.read().decode("utf-8", errors="ignore")
    return ingest_lines(text.splitlines(), source=source, db_path=db_path)

def check_feeds(raw_url: str, db_path: Path = DEFAULT_DB_PATH) -> dict:
    if not db_path.exists():
        return {"matched": False, "match_type": None, "sources": []}

    norm_url, host = normalize_entry(raw_url)
    if not host:
        return {"matched": False, "match_type": None, "sources": []}

    with sqlite3.connect(db_path) as conn:
        exact_rows = conn.execute(
            "SELECT DISTINCT source FROM feed_entries WHERE normalized_url = ?",
            (norm_url,),
        ).fetchall()
        if exact_rows:
            return {
                "matched": True,
                "match_type": "exact_url",
                "sources": sorted(row[0] for row in exact_rows),
            }

        host_rows = conn.execute(
            "SELECT DISTINCT source FROM feed_entries WHERE host = ?",
            (host,),
        ).fetchall()
        if host_rows:
            return {
                "matched": True,
                "match_type": "host",
                "sources": sorted(row[0] for row in host_rows),
            }

    return {"matched": False, "match_type": None, "sources": []}
