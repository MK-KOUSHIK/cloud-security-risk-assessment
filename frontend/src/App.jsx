import { useState, useEffect } from "react";
import "./App.css";

import { Topbar } from "./components/Topbar";
import { HeroEditorial } from "./components/HeroEditorial";
import { TransitionBar } from "./components/TransitionBar";
import { FindingsExplorer } from "./components/FindingsExplorer";
import { TargetAssets } from "./components/TargetAssets";
import { Footer } from "./components/Footer";
import { AlertTriangleIcon, XIcon, ArrowRightIcon } from "./components/Icons";

const API_BASE_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000";

function App() {
  const [scanResult, setScanResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [scanTime, setScanTime] = useState(null);
  const [isConnected, setIsConnected] = useState(false);

  // Real-time backend health check polling
  useEffect(() => {
    let isMounted = true;

    const pollHealth = async () => {
      try {
        const response = await fetch(`${API_BASE_URL}/health`);
        if (isMounted) {
          setIsConnected(response.ok);
        }
      } catch {
        if (isMounted) {
          setIsConnected(false);
        }
      }
    };

    pollHealth();
    const interval = setInterval(pollHealth, 30000);
    return () => {
      isMounted = false;
      clearInterval(interval);
    };
  }, []);

  // Execute real Azure security scan against FastAPI backend
  const runScan = async () => {
    setLoading(true);
    setError("");

    try {
      const response = await fetch(`${API_BASE_URL}/scan`, {
        method: "POST",
      });

      if (!response.ok) {
        let errorDetail = "Security scan failed";
        try {
          const errorData = await response.json();
          if (errorData?.detail) {
            errorDetail = errorData.detail;
          }
        } catch {
          // Use default error string
        }
        throw new Error(errorDetail);
      }

      const data = await response.json();
      setScanResult(data);
      setScanTime(new Date());
      setIsConnected(true);
    } catch (err) {
      setError(
        err.message ||
          "Unable to connect to the backend. Make sure FastAPI is running on port 8000."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="editorial-app-layout">
      {/* Editorial Navigation */}
      <Topbar
        onRunScan={runScan}
        loading={loading}
        isConnected={isConnected}
      />

      <main className="editorial-main-content">
        {/* Section A: Asymmetric Editorial Hero with Atmospheric Gradient */}
        <HeroEditorial
          onRunScan={runScan}
          loading={loading}
          isConnected={isConnected}
          scanResult={scanResult}
          scanTime={scanTime}
        />

        {/* Real-time Error Notification */}
        {error && (
          <div className="editorial-error-banner" role="alert">
            <AlertTriangleIcon size={18} color="#DC2626" />
            <div className="error-body">
              <strong>Security Scan Error:</strong>
              <p>{error}</p>
            </div>
            <div className="error-actions-group">
              <button
                className="error-retry-action-btn"
                onClick={runScan}
                disabled={loading}
              >
                Retry Scan
              </button>
              <button
                className="error-close-btn"
                onClick={() => setError("")}
                aria-label="Dismiss error"
              >
                <XIcon size={16} />
              </button>
            </div>
          </div>
        )}

        {/* Transition Bar: Bridging the gradient into the light editorial section */}
        <TransitionBar />

        {/* Section C: Real Assessment Findings & Controls Explorer */}
        {scanResult ? (
          <FindingsExplorer
            findings={scanResult.findings}
            onRescan={runScan}
            loading={loading}
          />
        ) : (
          <section className="pre-scan-invitation-section" id="findings">
            <div className="invitation-container">
              <div className="invitation-header">
                <span className="editorial-eyebrow">AUDIT INVENTORY</span>
                <h3 className="invitation-title">
                  Security Controls & Finding Repository
                </h3>
                <p className="invitation-desc">
                  Initiate an audit scan to evaluate 10 security checks across
                  Storage firewall policies, TLS 1.2 enforcement, and Network Security
                  Group port exposures.
                </p>
                <button
                  className="btn-editorial-primary"
                  onClick={runScan}
                  disabled={loading}
                >
                  <span>Initiate Azure Scan Now</span>
                  <ArrowRightIcon size={16} />
                </button>
              </div>
            </div>
          </section>
        )}

        {/* Section D: Azure Asset Topology */}
        <TargetAssets />
      </main>

      {/* Section E: Minimal Editorial Footer */}
      <Footer />
    </div>
  );
}

export default App;