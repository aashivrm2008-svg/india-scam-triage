# India Scam Triage — Threat Model & Institutional Grounding

## 1. Why India-Specific URL & Message Triage Matters
Generic global phishing filters under-perform on Indian consumer scams for three structural reasons:
1. **Domain namespace conventions:** Legitimate Indian institutions rely on `.gov.in`, `.nic.in`, `.ac.in`, `.edu.in`, `.co.in`, `.org.in`, and `.sbi`, which attackers mimic via hyphenated lookalikes (`sbi-kyc-update.*`, `uidai-aadhaar-verify.*`) and leetspeak substitutions (`sb1`, `hdfc-rekyc`).
2. **Code-mixed social engineering (English + Hinglish):** SMS and WhatsApp lures frequently pair urgent financial triggers with Hinglish phrasing (`"account band ho jayega"`, `"kyc update karein"`, `"upi pin dalen"`) that pure English keyword filters miss.
3. **Campus & early-career targeting:** College students routinely receive fraudulent internship offers requesting upfront "registration fees" or "security deposits" over UPI, alongside fake scholarship and exam-portal links.

## 2. Primary Institutional & Reporting References (India)
When `India Scam Triage` flags a link or message (`suspicious` or `high_risk`), it directs users to official Indian response channels rather than leaving them with an unexplained score:
- **Indian Cyber Crime Coordination Centre (I4C), Ministry of Home Affairs (MHA):** Operates the **1930** National Cybercrime Helpline for rapid financial fraud reporting and transaction freezing, alongside the [National Cyber Crime Reporting Portal](https://cybercrime.gov.in).
- **Department of Telecommunications (DoT) — Sanchar Saathi (Chakshu):** Official portal at [Sanchar Saathi](https://sancharsaathi.gov.in) enabling citizens to report suspected fraud communications received via SMS, WhatsApp, or voice call.
- **Reserve Bank of India (RBI):** Publishes annual fraud monitoring disclosures in the [RBI Annual Report](https://rbi.org.in) tracking digital payment, card, and internet banking fraud trends and consumer protection guidelines (zero-liability reporting windows).
- **Open Threat Intelligence Feeds:** Local SQLite cache (`data/threat_feeds.db`) ingests active URLs from [OpenPhish](https://openphish.com) and [Phishing.Database](https://github.com) for sub-millisecond offline lookups without leaking user queries to third-party APIs.

## 3. Known Limitations & Planned Evaluation Extensions
- **Current scope:** Lexical token-boundary matching, Punycode/IDN script detection, cached threat-feed lookup, SSRF-protected redirect/TLS inspection, and rule-based English/Hinglish lure extraction.
- **Next research milestone:** Collect an anonymized, IRB/consent-compliant campus survey of scam messages received by students in Delhi-NCR to measure precision/recall across regional languages and track false positives on legitimate transactional bank/university alerts.
