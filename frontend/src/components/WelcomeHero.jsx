import { DatabaseIcon, ShieldIcon, ZapIcon } from "./Icons";

export function WelcomeHero({ onRunScan, loading }) {
  return (
    <section className="welcome-hero-card">
      <div className="welcome-hero-glow"></div>

      <div className="welcome-hero-content">
        <div className="welcome-badge">
          <span className="badge-ring"></span>
          <span>ENTERPRISE CLOUD POSTURE MANAGEMENT</span>
        </div>

        <h2 className="welcome-title">
          Ready for Autonomous <span className="gradient-text">Azure Assessment</span>
        </h2>

        <p className="welcome-desc">
          Click below to initiate an automated, non-invasive security audit of your
          configured Microsoft Azure tenant. Evaluates storage encryption, network
          firewalls, and identity boundaries in real-time.
        </p>

        <div className="welcome-action-wrap">
          <button
            className="welcome-cta-btn"
            onClick={onRunScan}
            disabled={loading}
          >
            <span className="btn-glow"></span>
            <svg
              width="18"
              height="18"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2.2"
            >
              <polygon points="5 3 19 12 5 21 5 3" />
            </svg>
            <span>Run Azure Security Scan</span>
          </button>
        </div>

        {/* Feature Highlights Grid from reference image */}
        <div className="welcome-features-grid">
          <div className="welcome-feature-item">
            <div className="feature-icon-pill">
              <DatabaseIcon size={16} color="#A78BFA" />
            </div>
            <h4>Storage Security</h4>
            <p>
              Audits HTTPS enforcement, TLS 1.2+, blob public access, and default
              network firewall policies.
            </p>
          </div>

          <div className="welcome-feature-item">
            <div className="feature-icon-pill">
              <ShieldIcon size={16} color="#38BDF8" />
            </div>
            <h4>Network Exposure</h4>
            <p>
              Inspects NSG rules for public exposure across SSH (22), RDP (3389),
              HTTP (80), and database ports.
            </p>
          </div>

          <div className="welcome-feature-item">
            <div className="feature-icon-pill">
              <ZapIcon size={16} color="#FBBF24" />
            </div>
            <h4>CIS Risk Scoring</h4>
            <p>
              Evaluates multi-factor severity weights to compute an actionable risk
              score from 0 to 100.
            </p>
          </div>
        </div>
      </div>
    </section>
  );
}
