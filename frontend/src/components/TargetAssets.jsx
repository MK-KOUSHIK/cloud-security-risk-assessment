import { FolderIcon, DatabaseIcon, NetworkIcon } from "./Icons";

export function TargetAssets() {
  return (
    <section className="assets-section-editorial" id="assets">
      <div className="assets-editorial-container">
        <div className="assets-header-editorial">
          <span className="editorial-eyebrow">ENVIRONMENT ARCHITECTURE</span>
          <h2 className="assets-main-title">Audited Azure Cloud Topology</h2>
          <p className="assets-subtext">
            Configuration state collected via Microsoft Entra Service Principal credentials.
          </p>
        </div>

        <div className="assets-editorial-grid">
          {/* Asset 1: Resource Group */}
          <div className="asset-panel-editorial">
            <div className="asset-top-row">
              <div className="asset-category-wrap">
                <FolderIcon size={13} color="#7C3AED" />
                <span className="asset-category">RESOURCE GROUP</span>
              </div>
              <span className="asset-tag active">Scope Bound</span>
            </div>
            <h3 className="asset-title">rg-cloud-security-demo</h3>
            <div className="asset-meta-list">
              <div className="asset-meta-item">
                <span className="meta-key">Location:</span>
                <span className="meta-val">Central India (centralindia)</span>
              </div>
              <div className="asset-meta-item">
                <span className="meta-key">Access Role:</span>
                <span className="meta-val">Reader (Role Assignment)</span>
              </div>
            </div>
          </div>

          {/* Asset 2: Storage Account */}
          <div className="asset-panel-editorial">
            <div className="asset-top-row">
              <div className="asset-category-wrap">
                <DatabaseIcon size={13} color="#2563EB" />
                <span className="asset-category">MICROSOFT.STORAGE</span>
              </div>
              <span className="asset-tag verified">Audited</span>
            </div>
            <h3 className="asset-title">stcloudsecuritydemo26</h3>
            <div className="asset-meta-list">
              <div className="asset-meta-item">
                <span className="meta-key">Services:</span>
                <span className="meta-val">Blob, Table, Queue, File</span>
              </div>
              <div className="asset-meta-item">
                <span className="meta-key">Evaluated:</span>
                <span className="meta-val">HTTPS, TLS 1.2+, Firewalls</span>
              </div>
            </div>
          </div>

          {/* Asset 3: NSG */}
          <div className="asset-panel-editorial">
            <div className="asset-top-row">
              <div className="asset-category-wrap">
                <NetworkIcon size={13} color="#D97706" />
                <span className="asset-category">MICROSOFT.NETWORK</span>
              </div>
              <span className="asset-tag verified">Audited</span>
            </div>
            <h3 className="asset-title">nsg-cloud-security-demo</h3>
            <div className="asset-meta-list">
              <div className="asset-meta-item">
                <span className="meta-key">Inspection:</span>
                <span className="meta-val">Inbound / Outbound Rules</span>
              </div>
              <div className="asset-meta-item">
                <span className="meta-key">Ports Monitored:</span>
                <span className="meta-val">SSH (22), RDP (3389), HTTP (80), DB</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
