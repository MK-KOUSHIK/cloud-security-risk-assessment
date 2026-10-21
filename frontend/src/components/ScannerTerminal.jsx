import { useState, useEffect } from "react";
import { PlayIcon, CheckCircleIcon } from "./Icons";

const SCAN_STAGES = [
  "Authenticating to Microsoft Entra ID via ClientSecretCredential...",
  "Querying Azure Storage Account 'stcloudsecuritydemo26'...",
  "Auditing TLS 1.2 enforcement, Shared Key policies & Firewall rules...",
  "Connecting to Azure Network Management API...",
  "Scanning Network Security Group 'nsg-cloud-security-demo' rules...",
  "Evaluating port exposures (SSH, RDP, HTTP, DB, Wildcards)...",
  "Running multi-factor CIS risk score engine...",
];

export function ScannerTerminal() {
  const [elapsed, setElapsed] = useState(0);
  const [stage, setStage] = useState(0);

  useEffect(() => {
    const timer = setInterval(() => {
      setElapsed((prev) => prev + 1);
    }, 1000);

    const stageTimer = setInterval(() => {
      setStage((prev) => (prev < SCAN_STAGES.length - 1 ? prev + 1 : prev));
    }, 700);

    return () => {
      clearInterval(timer);
      clearInterval(stageTimer);
    };
  }, []);

  return (
    <div className="terminal-hud-card">
      <div className="terminal-hud-header">
        <div className="terminal-hud-dots">
          <span className="dot red"></span>
          <span className="dot yellow"></span>
          <span className="dot green"></span>
        </div>
        <div className="terminal-hud-title">
          AZURE SECURITY SCANNER · LIVE AUDIT HUD
        </div>
        <div className="terminal-hud-timer">
          Elapsed: {elapsed < 10 ? `0${elapsed}` : elapsed}s
        </div>
      </div>

      <div className="terminal-hud-body">
        <div className="scanner-radar-visual">
          <div className="radar-sweep-circle">
            <div className="radar-line"></div>
          </div>
          <div className="radar-status-text">
            AUDITING LIVE AZURE SUBSCRIPTION
          </div>
        </div>

        <div className="terminal-log-feed">
          {SCAN_STAGES.slice(0, stage + 1).map((text, idx) => (
            <div
              className={`terminal-log-row ${
                idx === stage ? "active-row" : "completed-row"
              }`}
              key={idx}
            >
              <span className="log-time">[00:0{idx + 1}]</span>
              <span className="log-status">
                {idx === stage ? (
                  <PlayIcon size={11} color="var(--accent-purple, #7C3AED)" />
                ) : (
                  <CheckCircleIcon size={12} color="#16A34A" />
                )}
              </span>
              <span className="log-msg">{text}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
