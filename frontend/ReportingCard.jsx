import { ShieldAlert, ExternalLink, PhoneCall } from "lucide-react";

export default function ReportingCard({ verdict }) {
  if (!verdict || verdict === "low_risk") return null;

  return (
    <div className="report-card">
      <div className="report-head">
        <ShieldAlert size={18} />
        <strong>Next steps for users in India</strong>
      </div>
      <ul>
        <li>
          <PhoneCall size={14} /> If money was debited or UPI/card details were entered, call{" "}
          <strong>1930</strong> immediately.
        </li>
        <li>
          Report the incident on the{" "}
          <a href="https://cybercrime.gov.in" target="_blank" rel="noreferrer">
            National Cyber Crime Reporting Portal <ExternalLink size={12} />
          </a>{" "}
          with screenshots, sender number, and transaction UTR.
        </li>
        <li>
          Flag suspected fraud SMS, WhatsApp messages, or calls on{" "}
          <a href="https://sancharsaathi.gov.in" target="_blank" rel="noreferrer">
            Sanchar Saathi <ExternalLink size={12} />
          </a>
          .
        </li>
      </ul>
    </div>
  );
}
