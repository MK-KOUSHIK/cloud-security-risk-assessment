import { useState } from "react";
import {
  DatabaseIcon,
  ShieldIcon,
  RefreshCwIcon,
  SearchIcon,
  XIcon,
  SparkleIcon,
  ChevronDownIcon,
  ChevronUpIcon,
  CopyIcon,
  CheckIcon,
} from "./Icons";

export function FindingsExplorer({ findings, onRescan, loading }) {
  const [activeFilter, setActiveFilter] = useState("all");
  const [searchQuery, setSearchQuery] = useState("");
  const [expandedId, setExpandedId] = useState(null);
  const [copiedId, setCopiedId] = useState(null);

  if (!findings || findings.length === 0) return null;

  // Filter calculations
  const actionRequiredCount = findings.filter((f) => f.severity !== "PASS").length;
  const passedCount = findings.filter((f) => f.severity === "PASS").length;
  const storageCount = findings.filter((f) =>
    f.resource_type.toLowerCase().includes("storage")
  ).length;
  const nsgCount = findings.filter((f) =>
    f.resource_type.toLowerCase().includes("network")
  ).length;

  const filteredFindings = findings.filter((finding) => {
    // Category filter
    if (activeFilter === "action" && finding.severity === "PASS") return false;
    if (activeFilter === "passed" && finding.severity !== "PASS") return false;
    if (
      activeFilter === "storage" &&
      !finding.resource_type.toLowerCase().includes("storage")
    )
      return false;
    if (
      activeFilter === "network" &&
      !finding.resource_type.toLowerCase().includes("network")
    )
      return false;

    // Search query
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      const matchTitle = finding.title.toLowerCase().includes(q);
      const matchRule = finding.rule_id.toLowerCase().includes(q);
      const matchResource = finding.resource_name.toLowerCase().includes(q);
      const matchDesc = finding.description?.toLowerCase().includes(q);
      return matchTitle || matchRule || matchResource || matchDesc;
    }

    return true;
  });

  const toggleExpand = (ruleId) => {
    setExpandedId(expandedId === ruleId ? null : ruleId);
  };

  const copyRuleId = (ruleId, e) => {
    e.stopPropagation();
    navigator.clipboard.writeText(ruleId);
    setCopiedId(ruleId);
    setTimeout(() => setCopiedId(null), 1800);
  };

  const getSeverityBadgeClass = (severity) => {
    if (severity === "CRITICAL") return "badge-crit";
    if (severity === "HIGH") return "badge-high";
    if (severity === "MEDIUM") return "badge-med";
    return "badge-pass";
  };

  return (
    <section className="findings-section-editorial" id="findings">
      <div className="findings-editorial-container">
        {/* Editorial Section Header */}
        <div className="findings-header-editorial">
          <div>
            <span className="editorial-eyebrow">AUDIT INVENTORY</span>
            <h2 className="findings-main-title">
              Evaluated Controls & Threat Vectors
            </h2>
          </div>

          <button
            className="btn-editorial-secondary"
            onClick={onRescan}
            disabled={loading}
          >
            <span>Scan Again</span>
            <RefreshCwIcon size={13} className={loading ? "spin" : ""} />
          </button>
        </div>

        {/* Editorial Filter Toolbar */}
        <div className="filter-toolbar-editorial">
          <div className="filter-pills-list">
            <button
              className={`editorial-pill ${activeFilter === "all" ? "active" : ""}`}
              onClick={() => setActiveFilter("all")}
            >
              All Controls <span className="pill-badge">{findings.length}</span>
            </button>
            <button
              className={`editorial-pill ${activeFilter === "action" ? "active" : ""}`}
              onClick={() => setActiveFilter("action")}
            >
              Action Required{" "}
              <span className="pill-badge alert">{actionRequiredCount}</span>
            </button>
            <button
              className={`editorial-pill ${activeFilter === "passed" ? "active" : ""}`}
              onClick={() => setActiveFilter("passed")}
            >
              Passed Checks{" "}
              <span className="pill-badge pass">{passedCount}</span>
            </button>
            <button
              className={`editorial-pill ${activeFilter === "storage" ? "active" : ""}`}
              onClick={() => setActiveFilter("storage")}
            >
              Storage <span className="pill-badge">{storageCount}</span>
            </button>
            <button
              className={`editorial-pill ${activeFilter === "network" ? "active" : ""}`}
              onClick={() => setActiveFilter("network")}
            >
              NSG Firewalls <span className="pill-badge">{nsgCount}</span>
            </button>
          </div>

          {/* Minimal Search Input */}
          <div className="editorial-search-wrap">
            <SearchIcon size={14} className="search-icon-svg" />
            <input
              type="text"
              placeholder="Search rule ID, title, resource..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              aria-label="Search findings"
            />
            {searchQuery && (
              <button
                className="clear-search-btn"
                onClick={() => setSearchQuery("")}
                aria-label="Clear search"
              >
                <XIcon size={13} />
              </button>
            )}
          </div>
        </div>

        {/* Findings List Container */}
        <div className="findings-feed-editorial">
          {filteredFindings.length === 0 ? (
            <div className="findings-empty-editorial">
              <div className="empty-symbol-wrap">
                <SparkleIcon size={24} color="#7C3AED" />
              </div>
              <h3>No findings match the selected filter</h3>
              <p>Clear your search query or choose a different category pill above.</p>
            </div>
          ) : (
            filteredFindings.map((finding) => {
              const isExpanded = expandedId === finding.rule_id;
              const isStorage = finding.resource_type
                .toLowerCase()
                .includes("storage");

              return (
                <div
                  className={`finding-row-editorial ${finding.severity.toLowerCase()} ${
                    isExpanded ? "expanded" : ""
                  }`}
                  key={finding.rule_id}
                  onClick={() => toggleExpand(finding.rule_id)}
                >
                  <div className="finding-row-top">
                    {/* Left Meta Group */}
                    <div className="finding-row-meta">
                      <span
                        className={`sev-indicator ${getSeverityBadgeClass(
                          finding.severity
                        )}`}
                      >
                        {finding.severity}
                      </span>

                      <button
                        className="rule-code-chip"
                        onClick={(e) => copyRuleId(finding.rule_id, e)}
                        title="Click to copy Rule ID"
                      >
                        <code>{finding.rule_id}</code>
                        <span className="copy-label">
                          {copiedId === finding.rule_id ? (
                            <>
                              <CheckIcon size={10} color="#16A34A" />
                              <span>Copied</span>
                            </>
                          ) : (
                            <>
                              <CopyIcon size={10} />
                              <span>Copy</span>
                            </>
                          )}
                        </span>
                      </button>

                      <span className="resource-code-chip">
                        <span className="icon-tiny">
                          {isStorage ? (
                            <DatabaseIcon size={12} color="#6D28D9" />
                          ) : (
                            <ShieldIcon size={12} color="#2563EB" />
                          )}
                        </span>
                        <span>{finding.resource_name}</span>
                      </span>
                    </div>

                    {/* Right Toggle */}
                    <div className="finding-row-toggle">
                      <span className="toggle-text">
                        {isExpanded ? (
                          <>
                            <span>Hide Guidance</span>
                            <ChevronUpIcon size={12} />
                          </>
                        ) : (
                          <>
                            <span>View Details</span>
                            <ChevronDownIcon size={12} />
                          </>
                        )}
                      </span>
                    </div>
                  </div>

                  {/* Finding Title & Description */}
                  <div className="finding-row-content">
                    <h3 className="finding-title-editorial">{finding.title}</h3>
                    <p className="finding-desc-editorial">{finding.description}</p>
                  </div>

                  {/* Remediation Drawer (Expanded State) */}
                  {isExpanded && (
                    <div
                      className="finding-remediation-drawer"
                      onClick={(e) => e.stopPropagation()}
                    >
                      <div className="remediation-drawer-header">
                        <span className="remediation-title">
                          RECOMMENDED REMEDIATION
                        </span>
                        <span className="remediation-scope">
                          Scope: {finding.resource_type}
                        </span>
                      </div>
                      <div className="remediation-code-box">
                        <code>{finding.recommendation}</code>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
}
