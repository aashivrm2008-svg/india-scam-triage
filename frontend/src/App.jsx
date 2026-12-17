import { useState } from "react";
import { ShieldCheck, Link2, MessageSquareWarning, ListChecks, Download } from "lucide-react";
import ReportingCard from "./ReportingCard";
import "./App.css";

const API_BASE = "";



const PRESETS = [
  { label: "Official SRM", url: "https://srmist.edu.in", net: false },
  { label: "SBI leetspeak spoof", url: "https://sb1-kyc-update.invalid", net: false },
  { label: "Boundary check", url: "https://thisbiotech.ac.in", net: false },
  { label: "SSRF loopback block", url: "http://127.0.0.1", net: true },
];

export default function App() {
  const [tab, setTab] = useState("url");
  const [url, setUrl] = useState("https://srmist.edu.in");
  const [checkNet, setCheckNet] = useState(false);
  const [msg, setMsg] = useState(
    "Urgent: Account blocked due to pending KYC. Share OTP at https://sb1-kyc-update.invalid"
  );
  const [batch, setBatch] = useState(
    "https://srmist.edu.in"
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [singleResult, setSingleResult] = useState(null);
  const [batchResult, setBatchResult] = useState(null);

  async function postJson(path, body) {
    setLoading(true);
    setError("");
    try {
      const res = await fetch(`${API_BASE}${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} on ${path}`);
      return await res.json();
    } catch (err) {
      setError(err.message);
      return null;
    } finally {
      setLoading(false);
    }
  }

  async function scanUrl(targetUrl = url, net = checkNet) {
    const data = await postJson("/analyze", { url: targetUrl.trim(), check_network: net });
    if (data) {
      setBatchResult(null);
      setSingleResult(data);
    }
  }

  async function scanMessage() {
    const data = await postJson("/analyze-message", { text: msg.trim() });
    if (data) {
      setBatchResult(null);
      setSingleResult(data);
    }
  }

  async function scanBatch() {
    const urls = batch
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const data = await postJson("/analyze-batch", { urls });
    if (data) {
      setSingleResult(null);
      setBatchResult(data);
    }
  }

  function downloadJson(payload) {
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "india-scam-triage-report.json";
    link.click();
  }

  return (
    <div className="page">
      <header className="header">
        <div>
          <span className="pill">
            <ShieldCheck size={14} /> Local Triage Engine
          </span>
          <h1>India Scam Triage</h1>
          <p className="subtitle">
            Explainable URL and SMS/WhatsApp checks for Indian banking, government, and campus
            impersonation patterns with SSRF-safe network inspection.
          </p>
        </div>
        <a className="docs-btn" href="http://127.0.0" target="_blank" rel="noreferrer">
          OpenAPI Docs
        </a>
      </header>

      <nav className="tabs">
        <button className={tab === "url" ? "active" : ""} onClick={() => setTab("url")}>
          <Link2 size={15} /> Single URL
        </button>
        <button className={tab === "msg" ? "active" : ""} onClick={() => setTab("msg")}>
          <MessageSquareWarning size={15} /> SMS / WhatsApp
        </button>
        <button className={tab === "batch" ? "active" : ""} onClick={() => setTab("batch")}>
          <ListChecks size={15} /> Batch Scan
        </button>
      </nav>

      {tab === "url" && (
        <section className="panel">
          <div className="input-row">
            <input
              type="text"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && scanUrl()}
              placeholder="Paste URL to inspect..."
            />
            <button className="primary" disabled={loading} onClick={() => scanUrl()}>
              {loading ? "Scanning..." : "Analyze URL"}
            </button>
          </div>
          <label className="checkbox">
            <input
              type="checkbox"
              checked={checkNet}
              onChange={(e) => setCheckNet(e.target.checked)}
            />
            Run SSRF-safe redirect &amp; TLS certificate check
          </label>
          <div className="presets">
            {PRESETS.map((p) => (
              <button
                key={p.label}
                className="chip"
                type="button"
                onClick={() => {
                  setUrl(p.url);
                  setCheckNet(p.net);
                  scanUrl(p.url, p.net);
                }}
              >
                {p.label}
              </button>
            ))}
          </div>
        </section>
      )}

      {tab === "msg" && (
        <section className="panel">
          <textarea rows={3} value={msg} onChange={(e) => setMsg(e.target.value)} />
          <div className="actions-end">
            <button className="primary" disabled={loading} onClick={scanMessage}>
              {loading ? "Scanning..." : "Scan Message"}
            </button>
          </div>
        </section>
      )}

      {tab === "batch" && (
        <section className="panel">
          <textarea rows={4} value={batch} onChange={(e) => setBatch(e.target.value)} />
          <div className="actions-end">
            <button className="primary" disabled={loading} onClick={scanBatch}>
              {loading ? "Scanning..." : "Scan All URLs"}
            </button>
          </div>
        </section>
      )}

      {error && <div className="error-banner">Request failed: {error}</div>}

      {singleResult && (
        <section className="panel">
          <div className="result-top">
            <div className="verdict-group">
              <span className={`badge ${singleResult.verdict}`}>
                {singleResult.verdict.replace("_", " ")}
              </span>
              <strong>{singleResult.risk_score} / 100</strong>
            </div>
            <button className="chip" type="button" onClick={() => downloadJson(singleResult)}>
              <Download size={13} /> Export JSON
            </button>
          </div>
          <div className="meter">
            <div
              className={`meter-fill ${singleResult.verdict}`}
              style={{ width: `${Math.max(4, singleResult.risk_score)}%` }}
            />
          </div>
          <ul className="reasons">
            {(singleResult.reasons?.length
              ? singleResult.reasons
              : ["No lexical, feed, lure, or network risk signals triggered."]
            ).map((item, idx) => (
              <li key={idx}>{item}</li>
            ))}
          </ul>
          <ReportingCard verdict={singleResult.verdict} />
        </section>
      )}

      {batchResult && (
        <section className="panel">
          <table>
            <thead>
              <tr>
                <th>URL</th>
                <th>Verdict</th>
                <th>Score</th>
              </tr>
            </thead>
            <tbody>
              {batchResult.results.map((item, idx) => (
                <tr key={idx}>
                  <td className="mono">{item.url}</td>
                  <td>
                    <span className={`badge ${item.verdict}`}>
                      {item.verdict.replace("_", " ")}
                    </span>
                  </td>
                  <td>{item.risk_score}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <footer className="privacy-note">
        Privacy note: Scans run against your configured API instance without storing phone numbers,
        OTPs, or account credentials.
      </footer>
    </div>
  );
}
