from difflib import SequenceMatcher
import re
import unicodedata
from urllib.parse import urlparse

PROTECTED_BRANDS = {
    "sbi": {"sbi.co.in", "onlinesbi.sbi"},
    "hdfc": {"hdfcbank.com"},
    "icici": {"icicibank.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "uidai": {"uidai.gov.in"},
    "irctc": {"irctc.co.in"},
    "digilocker": {"digilocker.gov.in"},
    "srmist": {"srmist.edu.in"},
}

LEET_MAP = str.maketrans("0134578", "oieastb")

def extract_host(raw_url: str) -> str:
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = "https://" + candidate
    return (urlparse(candidate).hostname or "").rstrip(".").lower()

def is_official_domain(host: str, official_domains: set[str]) -> bool:
    return any(host == d or host.endswith("." + d) for d in official_domains)

def tokenize_host(host: str) -> list[str]:
    raw_tokens = [t for t in re.split(r"[.\-_]+", host) if len(t) >= 3]
    return [t.translate(LEET_MAP) for t in raw_tokens]

def detect_homograph(host: str) -> dict:
    has_punycode = any(label.startswith("xn--") for label in host.split("."))
    non_ascii_chars = [ch for ch in host if ord(ch) > 127]
    scripts = sorted(
        {unicodedata.name(ch, "UNKNOWN").split()[0] for ch in non_ascii_chars}
    )
    return {
        "has_punycode": has_punycode,
        "non_ascii_count": len(non_ascii_chars),
        "scripts": scripts,
    }

def detect_brand_spoof(host: str, threshold: float = 0.80) -> list[dict]:
    findings = []
    tokens = tokenize_host(host)

    for brand, official_domains in PROTECTED_BRANDS.items():
        if is_official_domain(host, official_domains):
            continue
        exact_token = brand in tokens
        best_score = max(
            (SequenceMatcher(None, brand, tok).ratio() for tok in tokens),
            default=0.0,
        )
        if exact_token or best_score >= threshold:
            findings.append(
                {
                    "brand": brand,
                    "similarity": 1.0 if exact_token else round(best_score, 2),
                    "match_mode": "token_exact" if exact_token else "fuzzy_token",
                    "official_domains": sorted(official_domains),
                }
            )
    return findings

def analyze_lexical(raw_url: str) -> dict:
    host = extract_host(raw_url)
    return {
        "host": host,
        "homograph": detect_homograph(host),
        "brand_spoofs": detect_brand_spoof(host),
    }
