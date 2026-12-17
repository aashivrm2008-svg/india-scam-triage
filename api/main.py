from pathlib import Path
import re
import sqlite3
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from signals.feeds import DEFAULT_DB_PATH, check_feeds
from signals.lexical import analyze_lexical
from signals.network import inspect_tls_certificate, trace_redirects

FRONTEND_DIST = Path(__file__).parent.parent / "frontend" / "dist"
STATIC_INDEX = FRONTEND_DIST / "index.html"
FALLBACK_INDEX = Path(__file__).parent / "static" / "index.html"
URL_REGEX = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)

MESSAGE_LURES = {
    "kyc_urgency": ("kyc", "pan update", "account blocked", "suspend", "re-kyc", "band ho"),
    "upi_payment": ("upi", "collect request", "cashback", "refund", "pin dal", "qr scan"),
    "fake_internship": ("registration fee", "security deposit", "offer letter fee", "guaranteed stipend"),
    "otp_credential": ("share otp", "send otp", "verify otp", "login immediately"),
}

app = FastAPI(title="India Scam Triage API", version="0.3.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

if (FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

class AnalyzeRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048)
    check_network: bool = Field(default=False)

class MessageRequest(BaseModel):
    text: str = Field(..., min_length=3, max_length=4000)

class BatchRequest(BaseModel):
    urls: list[str] = Field(..., min_length=1, max_length=25)

def compute_risk(lexical: dict, feed: dict, network: dict | None) -> tuple[int, str, list[str]]:
    score = 0
    reasons: list[str] = []

    if feed["matched"]:
        score += 70 if feed["match_type"] == "exact_url" else 50
        reasons.append(f"Matched threat feed ({', '.join(feed['sources'])}) via {feed['match_type']}.")

    if lexical["homograph"]["has_punycode"] or lexical["homograph"]["non_ascii_count"] > 0:
        score += 25
        reasons.append("Contains Punycode or non-ASCII characters (possible IDN homograph).")

    for spoof in lexical["brand_spoofs"]:
        score += 35
        mode = spoof.get("match_mode", "lexical")
        reasons.append(
            f"Imitates protected brand '{spoof['brand']}' via {mode} (similarity {spoof['similarity']})."
        )

    if network:
        redirects = network.get("redirects") or {}
        if redirects.get("blocked_reason"):
            score += 25
            reasons.append(f"Network check blocked: {redirects['blocked_reason']}.")
        elif redirects.get("hops", 0) >= 3:
            score += 15
            reasons.append(f"Long redirect chain ({redirects['hops']} hops).")

        tls = network.get("tls") or {}
        cert_age = tls.get("cert_age_days")
        if cert_age is not None and cert_age < 14:
            score += 20
            reasons.append(f"Recently issued TLS certificate ({cert_age} days old).")

    score = min(score, 100)
    verdict = "high_risk" if score >= 50 else "suspicious" if score >= 25 else "low_risk"
    return score, verdict, reasons

def run_single(url: str, check_network: bool = False) -> dict:
    lexical = analyze_lexical(url)
    feed = check_feeds(url)
    network = None

    if check_network:
        redirects = trace_redirects(url)
        tls = None
        if not redirects["blocked_reason"] and lexical["host"]:
            try:
                tls = inspect_tls_certificate(lexical["host"])
            except Exception as exc:
                tls = {"error": str(exc)}
        network = {"redirects": redirects, "tls": tls}

    score, verdict, reasons = compute_risk(lexical, feed, network)
    return {
        "url": url,
        "host": lexical["host"],
        "risk_score": score,
        "verdict": verdict,
        "reasons": reasons,
        "signals": {"lexical": lexical, "feed": feed, "network": network},
        "version": app.version,
    }

@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    target = STATIC_INDEX if STATIC_INDEX.exists() else FALLBACK_INDEX
    return FileResponse(target)

@app.get("/health")
def health() -> dict:
    return {"status": "ok", "version": app.version}

@app.get("/stats")
def stats() -> dict:
    cached = 0
    if Path(DEFAULT_DB_PATH).exists():
        with sqlite3.connect(DEFAULT_DB_PATH) as conn:
            cached = conn.execute("SELECT COUNT(*) FROM feed_entries").fetchone()[0]
    return {"cached_threat_urls": cached, "version": app.version}

@app.post("/analyze")
def analyze(payload: AnalyzeRequest) -> dict:
    return run_single(payload.url, payload.check_network)

@app.post("/analyze-message")
def analyze_message(payload: MessageRequest) -> dict:
    lowered = payload.text.lower()
    matched_categories = []
    reasons = []
    lure_score = 0

    for category, phrases in MESSAGE_LURES.items():
        hits = [p for p in phrases if p in lowered]
        if hits:
            matched_categories.append(category)
            lure_score += 25
            reasons.append(f"Detected {category.replace('_', ' ')} lure: {', '.join(hits)}.")

    extracted = [u.rstrip(".,;!") for u in URL_REGEX.findall(payload.text)]
    url_results = [run_single(u, False) for u in extracted[:10]]
    max_url_score = max((r["risk_score"] for r in url_results), default=0)
    for r in url_results:
        for reason in r["reasons"]:
            reasons.append(f"[{r['host']}] {reason}")

    score = min(100, max(max_url_score, lure_score) + (15 if max_url_score and lure_score else 0))
    verdict = "high_risk" if score >= 50 else "suspicious" if score >= 25 else "low_risk"
    return {
        "risk_score": score,
        "verdict": verdict,
        "lure_categories": matched_categories,
        "extracted_urls": url_results,
        "reasons": reasons,
        "version": app.version,
    }

@app.post("/analyze-batch")
def analyze_batch(payload: BatchRequest) -> dict:
    cleaned = [u.strip() for u in payload.urls if u.strip()]
    results = [run_single(u, False) for u in cleaned]
    return {"count": len(results), "results": results, "version": app.version}
