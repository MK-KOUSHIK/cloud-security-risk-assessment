import { useState, useEffect } from "react";
import { SparkleIcon, ArrowRightIcon } from "./Icons";

export function Topbar({ onRunScan, loading, isConnected }) {
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const handleScroll = () => {
      setScrolled(window.scrollY > 15);
    };
    window.addEventListener("scroll", handleScroll);
    return () => window.removeEventListener("scroll", handleScroll);
  }, []);

  return (
    <header className={`topbar-editorial ${scrolled ? "scrolled" : ""}`}>
      <div className="topbar-container">
        {/* Brand Wordmark (Editorial & Restrained) */}
        <div className="brand-editorial">
          <SparkleIcon size={13} className="brand-dot-icon" />
          <span className="brand-name">CLOUDGUARD</span>
          <span className="brand-separator">/</span>
          <span className="brand-sub">Azure Risk Intelligence</span>
        </div>

        {/* Minimal Navigation Links */}
        <nav className="nav-editorial" aria-label="Main Navigation">
          <a href="#overview" className="nav-editorial-link active">
            Overview
          </a>
          <a href="#findings" className="nav-editorial-link">
            Findings
          </a>
          <a href="#assets" className="nav-editorial-link">
            Cloud Assets
          </a>
        </nav>

        {/* Actions & Live Connection Status */}
        <div className="topbar-actions-editorial">
          {/* Subtle Connection Status */}
          <div
            className={`status-chip ${isConnected ? "online" : "offline"}`}
            title={
              isConnected
                ? "FastAPI backend connected and responsive"
                : "Unable to connect to FastAPI backend on port 8000"
            }
          >
            <span className="status-dot"></span>
            <span className="status-label">
              {isConnected ? "Azure Online" : "Backend Offline"}
            </span>
          </div>

          {/* Refined Editorial Scan Trigger */}
          <button
            className="btn-editorial-primary"
            onClick={onRunScan}
            disabled={loading}
            aria-label="Scan Azure Environment"
          >
            {loading ? (
              <>
                <span className="spinner-dot"></span>
                <span>Auditing Azure...</span>
              </>
            ) : (
              <>
                <span>Scan Azure Environment</span>
                <ArrowRightIcon size={14} className="btn-arrow" />
              </>
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
