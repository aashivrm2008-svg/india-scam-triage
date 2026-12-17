# India Scam Triage

Explainable URL, SMS/WhatsApp, and batch phishing triage service built for Indian banking, government, and campus impersonation patterns (`.gov.in`, `.nic.in`, `.ac.in`, `.edu.in`, `.co.in`, `.org.in`), paired with official Indian reporting workflows (`1930`, `cybercrime.gov.in`, `sancharsaathi.gov.in`).

## Key Capabilities
- **Token-Boundary Lexical & IDN Analysis (`signals/lexical.py`):** Detects Punycode/non-ASCII homograph domains and leetspeak brand impersonation (`sbi`, `hdfc`, `icici`, `paytm`, `phonepe`, `uidai`, `irctc`, `digilocker`, `srmist`) without substring false alarms on benign words (e.g., `thisbiotech.ac.in`).
- **Local Threat-Feed Cache (`signals/feeds.py` & `scripts/sync_feeds.py`):** SQLite-backed exact-URL and hostname lookup synced against active OpenPhish and Phishing.Database feeds (`700k+` entries) for sub-10ms offline triage without leaking user queries to third-party lookup APIs.
- **SSRF-Protected Network & TLS Inspection (`signals/network.py`):** Validates resolved DNS records against non-global IP ranges (`127.0.0.0/8`, RFC1918 private blocks, link-local) before every redirect hop and inspects TLS certificate age.
- **English + Hinglish Lure Extraction (`POST /analyze-message`):** Extracts embedded URLs and flags KYC/PAN urgency, UPI collect-request lures, OTP theft prompts, and fake internship registration-fee scams.
- **React Dashboard + OpenAPI Service (`frontend/` & `api/main.py`):** Unified single-port deployment serving the React UI at `/`, interactive API docs at `/docs`, and live feed counts at `/stats`.

## Offline Benchmark (`python eval.py`)
Evaluated across 15 legitimate Indian institutional domains, 8 synthetic Indian brand spoofs, and 100 live cached phishing URLs:
- **Precision:** `1.000`
- **Recall:** `1.000`
- **Benign Indian Domain False-Positive Rate:** `0.000`
- **Mean Lookup + Lexical Latency:** `< 10 ms/URL`

See [`docs/EVIDENCE_NOTES.md`](docs/EVIDENCE_NOTES.md) for threat-model assumptions and primary Indian institutional references.

## Local Quickstart
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m scripts.sync_feeds
python -m pytest
python eval.py
uvicorn api.main:app --host 0.0.0.0 --port 8000
```
Open `http://127.0.0.1:8000` for the web app or `http://127.0.0` for Swagger UI.
