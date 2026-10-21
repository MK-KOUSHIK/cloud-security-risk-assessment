import {
  AlertTriangleIcon,
  AlertCircleIcon,
  CheckCircleIcon,
} from "./Icons";

export function RiskPostureGauge({ summary, findings }) {
  if (!summary) return null;

  const score = summary.risk_score;
  const level = summary.risk_level;

  // Count severity groups
  const highCount = findings.filter(
    (f) => f.severity === "HIGH" || f.severity === "CRITICAL"
  ).length;
  const mediumCount = findings.filter((f) => f.severity === "MEDIUM").length;
  const passedCount = findings.filter((f) => f.severity === "PASS").length;

  const getLevelColor = () => {
    if (level === "CRITICAL") return "var(--rose-500)";
    if (level === "HIGH") return "var(--orange-500)";
    if (level === "MEDIUM") return "var(--amber-400)";
    return "var(--emerald-400)";
  };

  const getLevelGlow = () => {
    if (level === "CRITICAL") return "var(--glow-rose)";
    if (level === "HIGH") return "0 0 25px rgba(251, 146, 60, 0.4)";
    if (level === "MEDIUM") return "var(--glow-amber)";
    return "var(--glow-emerald)";
  };

  // SVG circular arc computation
  const radius = 80;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  return (
    <div className="posture-card" id="risk-posture">
      <div className="posture-header">
        <div>
          <span className="section-eyebrow">ENVIRONMENT SECURITY POSTURE</span>
          <h2 className="posture-title">Overall Risk & Exposure Gauge</h2>
        </div>
        <div className={`posture-badge ${level.toLowerCase()}`}>
          <span className="badge-dot"></span>
          <span>{level} RISK LEVEL</span>
        </div>
      </div>

      <div className="posture-body">
        {/* Orbital Radar Visualization */}
        <div className="orbital-gauge-container">
          {/* Decorative radar rings inspired by reference image */}
          <div className="radar-grid-ring ring-outer"></div>
          <div className="radar-grid-ring ring-mid"></div>
          <div className="radar-grid-ring ring-inner"></div>
          <div className="radar-sweep-beam"></div>

          <svg className="radial-gauge-svg" viewBox="0 0 200 200">
            <defs>
              <linearGradient id="scoreGradient" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#6366F1" />
                <stop offset="60%" stopColor="#A855F7" />
                <stop offset="100%" stopColor={getLevelColor()} />
              </linearGradient>
            </defs>

            {/* Background track */}
            <circle
              className="gauge-track"
              cx="100"
              cy="100"
              r={radius}
              strokeWidth="10"
            />

            {/* Animated Score Progress Arc */}
            <circle
              className="gauge-progress"
              cx="100"
              cy="100"
              r={radius}
              strokeWidth="10"
              strokeDasharray={circumference}
              strokeDashoffset={strokeDashoffset}
              stroke="url(#scoreGradient)"
            />
          </svg>

          {/* Center Score Reading */}
          <div className="gauge-center-content">
            <div className="gauge-score-number">{score}</div>
            <div className="gauge-score-total">/ 100</div>
            <div
              className="gauge-score-label"
              style={{ color: getLevelColor(), textShadow: getLevelGlow() }}
            >
              {level} RISK
            </div>
          </div>
        </div>

        {/* Detailed Breakdown Columns */}
        <div className="posture-breakdown">
          <div className="posture-narrative">
            <h3>Assessment Diagnosis</h3>
            <p>
              {score >= 70
                ? "Critical cloud vulnerabilities identified. Immediate remediation is mandatory to prevent exposure."
                : score >= 40
                  ? "High-priority attack surfaces detected. Storage firewall and network access require remediation."
                  : score >= 20
                    ? "Moderate risks identified. Review storage TLS and network exposure rules."
                    : "Excellent security posture. All core Azure baseline controls are properly hardened."}
            </p>
          </div>

          <div className="breakdown-grid">
            <div className="breakdown-item high-risk">
              <div className="breakdown-icon">
                <AlertTriangleIcon size={14} color="#FB923C" />
              </div>
              <div className="breakdown-data">
                <span className="breakdown-value">{highCount}</span>
                <span className="breakdown-label">High / Critical Findings</span>
              </div>
            </div>

            <div className="breakdown-item medium-risk">
              <div className="breakdown-icon">
                <AlertCircleIcon size={14} color="#FCD34D" />
              </div>
              <div className="breakdown-data">
                <span className="breakdown-value">{mediumCount}</span>
                <span className="breakdown-label">Medium Priority Risks</span>
              </div>
            </div>

            <div className="breakdown-item pass-risk">
              <div className="breakdown-icon">
                <CheckCircleIcon size={14} color="#4ADE80" />
              </div>
              <div className="breakdown-data">
                <span className="breakdown-value">{passedCount}</span>
                <span className="breakdown-label">Hardened Checks Passed</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
