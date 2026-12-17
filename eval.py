from pathlib import Path
import sqlite3
import time

from api.main import analyze_message, MessageRequest, run_single
from signals.feeds import DEFAULT_DB_PATH

BENIGN_INDIAN_URLS = [
    "https://srmist.edu.in",
    "https://srmist.edu.in",
    "https://thisbiotech.ac.in",
    "https://iitd.ac.in",
    "https://ashoka.edu.in",
    "https://uidai.gov.in",
    "https://digilocker.gov.in",
    "https://cybercrime.gov.in",
    "https://sancharsaathi.gov.in",
    "https://irctc.co.in",
    "https://sbi.co.in",
    "https://onlinesbi.sbi",
    "https://hdfcbank.com",
    "https://icicibank.com",
    "https://npci.org.in",
]

SYNTHETIC_INDIAN_SPOOFS = [
    "https://" + "sb1-kyc-update" + ".invalid",
    "https://" + "hdfc-rekyc-alert" + ".invalid",
    "https://" + "xn--pypal-4ve" + ".invalid",
    "https://" + "paytm-cashback-claim" + ".invalid",
    "https://" + "uidai-aadhaar-verify" + ".invalid",
    "https://" + "irctc-refund-desk" + ".invalid",
    "https://" + "srmist-fee-portal" + ".invalid",
    "https://" + "digilocker-doc-sync" + ".invalid",
]

MESSAGE_EVAL_CASES = [
    ("Urgent: Account blocked due to pending KYC. Share OTP at https://sb1-kyc-update.invalid", True),
    ("Aapka account band ho jayega, turant re-kyc update karein via UPI collect request", True),
    ("Congrats! Pay registration fee via UPI for guaranteed stipend internship: https://paytm-offer.invalid", True),
    ("Your SRMIST semester exam hall ticket is available at https://srmist.edu.in", False),
    ("Your SBI statement for November is ready. Visit https://sbi.co.in to view.", False),
    ("Download your verified marksheet anytime on https://digilocker.gov.in", False),
]

def load_real_feed_sample(limit: int = 100) -> list[str]:
    if not Path(DEFAULT_DB_PATH).exists():
        return []
    with sqlite3.connect(DEFAULT_DB_PATH) as conn:
        rows = conn.execute(
            "SELECT normalized_url FROM feed_entries LIMIT ?",
            (limit,),
        ).fetchall()
    return [f"https://{row[0]}" for row in rows]

def run_benchmark() -> None:
    real_phish = load_real_feed_sample(100)
    malicious_urls = SYNTHETIC_INDIAN_SPOOFS + real_phish

    tp = fp = tn = fn = 0
    latencies_ms: list[float] = []

    for url in BENIGN_INDIAN_URLS:
        t0 = time.perf_counter()
        res = run_single(url, check_network=False)
        latencies_ms.append((time.perf_counter() - t0) * 1000)
        if res["risk_score"] >= 25:
            fp += 1
        else:
            tn += 1

    for url in malicious_urls:
        t0 = time.perf_counter()
        res = run_single(url, check_network=False)
        latencies_ms.append((time.perf_counter() - t0) * 1000)
        if res["risk_score"] >= 25:
            tp += 1
        else:
            fn += 1

    msg_tp = msg_fp = msg_tn = msg_fn = 0
    for text, is_scam in MESSAGE_EVAL_CASES:
        res = analyze_message(MessageRequest(text=text))
        flagged = res["risk_score"] >= 25
        if is_scam and flagged:
            msg_tp += 1
        elif is_scam and not flagged:
            msg_fn += 1
        elif not is_scam and flagged:
            msg_fp += 1
        else:
            msg_tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    avg_ms = sum(latencies_ms) / len(latencies_ms)

    print("=== URL Benchmark (Live Cached Feeds + Indian Infrastructure) ===")
    print(f"Benign Indian URLs: {len(BENIGN_INDIAN_URLS)} | Malicious URLs: {len(malicious_urls)} ({len(real_phish)} live feed + {len(SYNTHETIC_INDIAN_SPOOFS)} Indian spoofs)")
    print(f"TP={tp} FP={fp} TN={tn} FN={fn}")
    print(f"Precision: {precision:.3f} | Recall: {recall:.3f} | Benign Indian FPR: {fpr:.3f}")
    print(f"Mean lookup + lexical latency: {avg_ms:.2f} ms/URL")
    print("\n=== SMS / WhatsApp Lure Benchmark (English + Hinglish) ===")
    print(f"TP={msg_tp} FP={msg_fp} TN={msg_tn} FN={msg_fn}")

if __name__ == "__main__":
    run_benchmark()
