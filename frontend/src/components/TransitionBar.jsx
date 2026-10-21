import {
  DatabaseIcon,
  ShieldIcon,
  ZapIcon,
  ArrowDownIcon,
} from "./Icons";

export function TransitionBar() {
  return (
    <div className="transition-bar-editorial">
      <div className="transition-bar-container">
        {/* Left Label */}
        <div className="transition-col-left">
          <span className="transition-eyebrow">AUDIT TARGET</span>
          <span className="transition-scope-text">
            Azure Subscription · rg-cloud-security-demo
          </span>
        </div>

        {/* Center Framed Micro-previews (Oxaley Reference) */}
        <div className="transition-col-center">
          <div className="micro-badge">
            <DatabaseIcon size={14} color="#6D28D9" className="badge-bullet-icon" />
            <span>Storage Security</span>
          </div>
          <div className="micro-badge">
            <ShieldIcon size={14} color="#2563EB" className="badge-bullet-icon" />
            <span>Network Exposure</span>
          </div>
          <div className="micro-badge">
            <ZapIcon size={14} color="#D97706" className="badge-bullet-icon" />
            <span>CIS v2.0 Rules</span>
          </div>
        </div>

        {/* Right Action / Indicator */}
        <div className="transition-col-right">
          <a href="#findings" className="scroll-indicator-link">
            <span>EXPLORE FINDINGS</span>
            <span className="scroll-icon-circle">
              <ArrowDownIcon size={12} />
            </span>
          </a>
        </div>
      </div>
    </div>
  );
}
