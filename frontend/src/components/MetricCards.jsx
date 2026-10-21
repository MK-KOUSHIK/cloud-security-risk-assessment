export function MetricCards({ summary }) {
  if (!summary) return null;

  const { risk_score, risk_level, total_findings, passed_checks } = summary;

  const getRiskClass = (level) => {
    if (level === "CRITICAL") return "critical";
    if (level === "HIGH") return "high";
    if (level === "MEDIUM") return "medium";
    return "low";
  };

  const passPercentage =
    total_findings > 0
      ? Math.round((passed_checks / total_findings) * 100)
      : 0;

  return (
    <section className="metrics-grid" aria-label="Key Security Metrics">
      {/* Metric 1: Risk Score */}
      <div className="metric-card card-risk">
        <div className="card-top-line"></div>
        <div className="metric-header">
          <span className="metric-title">Risk Score</span>
          <div className="metric-icon-wrap indigo">
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </div>
        </div>
        <div className="metric-body">
          <div className="metric-primary-value">
            {risk_score}
            <span className="metric-denom">/100</span>
          </div>
          <div className="metric-status-row">
            <span className={`status-pill ${getRiskClass(risk_level)}`}>
              {risk_score <= 20
                ? "Low Risk"
                : risk_score <= 50
                  ? "Elevated Risk"
                  : "High Exposure"}
            </span>
            <span className="metric-subtext">Weighted CIS formula</span>
          </div>
        </div>
      </div>

      {/* Metric 2: Risk Level */}
      <div className="metric-card card-level">
        <div className="card-top-line"></div>
        <div className="metric-header">
          <span className="metric-title">Threat Classification</span>
          <div className="metric-icon-wrap amber">
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <polygon points="12 2 2 22 22 22 12 2" />
              <line x1="12" y1="9" x2="12" y2="13" />
              <line x1="12" y1="17" x2="12.01" y2="17" />
            </svg>
          </div>
        </div>
        <div className="metric-body">
          <div className={`metric-primary-value ${getRiskClass(risk_level)}`}>
            {risk_level}
          </div>
          <div className="metric-status-row">
            <span className="metric-subtext">Environment posture rating</span>
          </div>
        </div>
      </div>

      {/* Metric 3: Total Findings */}
      <div className="metric-card card-findings">
        <div className="card-top-line"></div>
        <div className="metric-header">
          <span className="metric-title">Checks Evaluated</span>
          <div className="metric-icon-wrap violet">
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z" />
              <polyline points="14 2 14 8 20 8" />
              <line x1="16" y1="13" x2="8" y2="13" />
              <line x1="16" y1="17" x2="8" y2="17" />
              <polyline points="10 9 9 9 8 9" />
            </svg>
          </div>
        </div>
        <div className="metric-body">
          <div className="metric-primary-value">{total_findings}</div>
          <div className="metric-status-row">
            <span className="status-pill neutral">Storage & NSG Rules</span>
            <span className="metric-subtext">Active policy checks</span>
          </div>
        </div>
      </div>

      {/* Metric 4: Passed Controls */}
      <div className="metric-card card-passed">
        <div className="card-top-line"></div>
        <div className="metric-header">
          <span className="metric-title">Hardened Controls</span>
          <div className="metric-icon-wrap emerald">
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
            >
              <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14" />
              <polyline points="22 4 12 14.01 9 11.01" />
            </svg>
          </div>
        </div>
        <div className="metric-body">
          <div className="metric-primary-value pass-text">
            {passed_checks}
            <span className="metric-denom">/ {total_findings}</span>
          </div>
          <div className="metric-status-row">
            <span className="status-pill pass">{passPercentage}% Passed</span>
            <span className="metric-subtext">Verified secure</span>
          </div>
        </div>
      </div>
    </section>
  );
}
