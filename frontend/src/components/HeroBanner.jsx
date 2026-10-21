import { SparkleIcon } from "./Icons";

export function HeroBanner({ scanTime }) {
  return (
    <section className="hero-section" id="overview">
      <div className="hero-content">
        <div className="hero-badge">
          <SparkleIcon size={12} color="#818CF8" />
          <span>Microsoft Azure · Real-Time Security Assessment</span>
        </div>

        <h1 className="hero-title">
          Autonomous Security Intelligence{" "}
          <span className="gradient-text">from Architecture to Cloud</span>
        </h1>

        <p className="hero-description">
          Continuous configuration auditing and threat vector analysis across
          Azure Storage accounts, access policies, and Network Security Groups.
          Evaluated against CIS Microsoft Azure Foundations benchmarks.
        </p>

        {/* Environment Telemetry Chips */}
        <div className="telemetry-bar">
          <div className="telemetry-chip">
            <span className="chip-label">Resource Group:</span>
            <span className="chip-value">rg-cloud-security-demo</span>
          </div>

          <div className="telemetry-chip">
            <span className="chip-label">Primary Region:</span>
            <span className="chip-value">Central India (centralindia)</span>
          </div>

          <div className="telemetry-chip">
            <span className="chip-label">Engine:</span>
            <span className="chip-value">FastAPI + Azure SDK</span>
          </div>

          {scanTime && (
            <div className="telemetry-chip highlight">
              <span className="chip-label">Last Audited:</span>
              <span className="chip-value">{scanTime.toLocaleTimeString()}</span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
