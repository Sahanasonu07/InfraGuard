import {
    ShieldAlert,
    AlertTriangle,
    AlertCircle,
    Info
  } from "lucide-react";

  function FindingCard({ finding }) {
    const severityConfig = {
      Critical: {
        icon: ShieldAlert,
        className: "critical"
      },
      High: {
        icon: AlertTriangle,
        className: "high"
      },
      Medium: {
        icon: AlertCircle,
        className: "medium"
      },
      Low: {
        icon: Info,
        className: "low"
      }
    };

    const config =
      severityConfig[finding.severity] || severityConfig.Low;

    const Icon = config.icon;

    return (
      <div className="finding-card">
        <div className="finding-top">
          <div className={`severity-icon ${config.className}`}>
            <Icon size={20} />
          </div>

          <span className={`severity-badge ${config.className}`}>
            {finding.severity}
          </span>
        </div>

        <h3>{finding.title}</h3>

        <p>{finding.description}</p>

        <div className="finding-resource">
          <strong>Resource:</strong> {finding.resource}
        </div>

        <div className="recommendation">
          <strong>Recommended Fix</strong>
          <p>{finding.recommendation}</p>
        </div>
      </div>
    );
  }

  export default FindingCard;
