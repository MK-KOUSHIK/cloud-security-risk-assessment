import { ScannerTerminal } from "./ScannerTerminal";
import { RiskPostureGauge } from "./RiskPostureGauge";
import {
  SparkleIcon,
  ArrowRightIcon,
  ShieldIcon,
  DatabaseIcon,
  NetworkIcon,
} from "./Icons";

export function HeroEditorial({
  onRunScan,
  loading,
  isConnected,
  scanResult,
  scanTime,
}) {
  return (
    <section className="hero-editorial" id="overview">
      <div className="hero-editorial-atmosphere"></div>
      <div className="hero-editorial-glow"></div>

      <div className="hero-editorial-inner">
        {/* Top Editorial Eyebrow Row */}
        <div className="hero-eyebrow-row">
          <div className="eyebrow-chip">
            <SparkleIcon size={12} className="eyebrow-spark-icon" />
            <span>MICROSOFT AZURE · POSTURE AUDIT</span>
          </div>
          <div className="hero-tagline-text">
            Continuous configuration auditing engineered for enterprise Azure environments.
          </div>
        </div>

        {/* Asymmetric 2-Column Grid */}
        <div className="hero-grid-asymmetric">
          {/* Left Column: Editorial Headline & Actions */}
          <div className="hero-left-col">
            <h1 className="hero-editorial-heading">
              Clarity across
              <br />
              <span className="heading-muted">your cloud</span>
              <br />
              security posture.
            </h1>

            <p className="hero-editorial-desc">
              Non-invasive evaluation across Microsoft Azure Storage accounts, access
              policies, and Network Security Groups — scored directly against the CIS
              Microsoft Azure Foundations benchmark.
            </p>

            {/* Target Environment Telemetry */}
            <div className="hero-telemetry-row">
              <div className="telemetry-item">
                <span className="telemetry-label">RESOURCE GROUP</span>
                <span className="telemetry-val">rg-cloud-security-demo</span>
              </div>
              <div className="telemetry-item">
                <span className="telemetry-label">PRIMARY REGION</span>
                <span className="telemetry-val">Central India (centralindia)</span>
              </div>
              <div className="telemetry-item">
                <span className="telemetry-label">INTEGRATION</span>
                <span className="telemetry-val">FastAPI + Azure SDK</span>
              </div>
              {scanTime && (
                <div className="telemetry-item highlight">
                  <span className="telemetry-label">AUDITED AT</span>
                  <span className="telemetry-val">
                    {scanTime.toLocaleTimeString()}
                  </span>
                </div>
              )}
            </div>

            {/* Action Row */}
            <div className="hero-action-row">
              <button
                className="btn-hero-primary"
                onClick={onRunScan}
                disabled={loading}
                aria-label="Run Security Scan"
              >
                {loading ? (
                  <>
                    <span className="btn-spinner-editorial"></span>
                    <span>Auditing Azure Environment...</span>
                  </>
                ) : (
                  <>
                    <span>Run Security Scan</span>
                    <ArrowRightIcon size={16} className="btn-arrow-icon" />
                  </>
                )}
              </button>

              <div className="hero-action-meta">
                <span className="meta-indicator-dot"></span>
                <span>
                  {isConnected
                    ? "Target tenant connected · Real-time audit ready"
                    : "Connecting to local FastAPI backend..."}
                </span>
              </div>
            </div>
          </div>

          {/* Right Column: Information Panel / Visual Showcase */}
          <div className="hero-right-col">
            {loading ? (
              <ScannerTerminal />
            ) : scanResult ? (
              <RiskPostureGauge
                summary={scanResult.summary}
                findings={scanResult.findings}
              />
            ) : (
              /* Pre-Scan Standby Showcase Card (Art-directed hardware/orb aesthetic) */
              <div className="showcase-standby-card">
                <div className="standby-header">
                  <div className="standby-status-tag">
                    <span className="status-blink-dot"></span>
                    <span>STANDBY · READY TO AUDIT</span>
                  </div>
                  <span className="standby-badge">CIS AZURE v2.0</span>
                </div>

                {/* Concentric Orb Graphic (Oxaley Reference) */}
                <div className="standby-orb-visual">
                  <div className="orb-ring ring-1"></div>
                  <div className="orb-ring ring-2"></div>
                  <div className="orb-ring ring-3"></div>
                  <div className="orb-core">
                    <ShieldIcon size={24} color="#A78BFA" className="orb-core-symbol" />
                    <span className="orb-core-text">Azure Scope</span>
                  </div>
                </div>

                <div className="standby-details">
                  <div className="standby-title">Active Security Scope</div>
                  <p className="standby-subtext">
                    Audit targets Storage firewalls, blob exposure, TLS 1.2+
                    enforcement, and NSG rules across ports 22, 3389, 80, and DB ports.
                  </p>

                  <div className="standby-specs-grid">
                    <div className="spec-chip">
                      <span className="spec-icon">
                        <DatabaseIcon size={15} color="#A78BFA" />
                      </span>
                      <div className="spec-text">
                        <span className="spec-name">stcloudsecuritydemo26</span>
                        <span className="spec-type">Microsoft.Storage</span>
                      </div>
                    </div>
                    <div className="spec-chip">
                      <span className="spec-icon">
                        <NetworkIcon size={15} color="#38BDF8" />
                      </span>
                      <div className="spec-text">
                        <span className="spec-name">nsg-cloud-security-demo</span>
                        <span className="spec-type">Microsoft.Network</span>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </section>
  );
}
