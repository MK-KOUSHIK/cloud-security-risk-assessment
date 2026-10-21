import { SparkleIcon } from "./Icons";

export function Footer() {
  return (
    <footer className="footer-editorial">
      <div className="footer-editorial-inner">
        <div className="footer-brand-meta">
          <SparkleIcon size={12} color="var(--accent-purple, #7C3AED)" />
          <span className="brand-title">CLOUDGUARD</span>
          <span className="brand-dot">·</span>
          <span className="brand-desc">
            Azure Cloud Security Risk Assessment Engine
          </span>
        </div>

        <div className="footer-specs">
          <span>CIS Microsoft Azure Foundations Benchmark v2.0.0</span>
          <span className="brand-dot">·</span>
          <span>FastAPI + Azure Python SDK + React</span>
        </div>
      </div>
    </footer>
  );
}
