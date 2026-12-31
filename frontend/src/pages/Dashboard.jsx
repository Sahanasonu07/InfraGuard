import { useEffect, useState } from "react";
import { ShieldCheck, AlertTriangle, FileSearch, Activity } from "lucide-react";

import API from "../services/api";
import { useAuth } from "../context/AuthContext";

import Sidebar from "../components/Sidebar";
import ScanUpload from "../components/ScanUpload";
import FindingCard from "../components/FindingCard";

function Dashboard() {
  const { user } = useAuth();

  const [activePage, setActivePage] = useState("Dashboard");
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const loadHistory = async () => {
    try {
      const response = await API.get("/scans/history");
      setScans(response.data.scans || []);

      if (response.data.scans?.length > 0) {
        setSelectedScan(response.data.scans[0]);
      }
    } catch (err) {
      setError(
        err.response?.data?.message || "Unable to load scan history."
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  const handleScanComplete = (newScan) => {
    setScans((previous) => [newScan, ...previous]);
    setSelectedScan(newScan);
    setActivePage("Dashboard");
  };

  const totalFindings = scans.reduce(
    (total, scan) => total + (scan.findings?.length || 0),
    0
  );

  const criticalFindings = scans.reduce(
    (total, scan) =>
      total +
      (scan.findings?.filter((item) => item.severity === "Critical").length || 0),
    0
  );

  return (
    <div className="dashboard-layout">
      <Sidebar
        activePage={activePage}
        setActivePage={setActivePage}
      />

      <main className="dashboard-main">
        <header className="dashboard-header">
          <div>
            <h1>
              {activePage === "Dashboard"
                ? "Security Overview"
                : activePage}
            </h1>
            <p>Monitor and analyze your cloud infrastructure security.</p>
          </div>

          <div className="user-profile">
            <div className="user-avatar">
              {user?.name?.charAt(0)?.toUpperCase() || "U"}
            </div>
            <span>{user?.name || "User"}</span>
          </div>
        </header>

        {error && <div className="error-message">{error}</div>}

        {activePage === "Dashboard" && (
          <>
            <section className="stats-grid">
              <div className="stat-card">
                <div className="stat-icon blue">
                  <FileSearch />
                </div>
                <div>
                  <span>Total Scans</span>
                  <h2>{scans.length}</h2>
                </div>
              </div>

              <div className="stat-card">
                <div className="stat-icon purple">
                  <ShieldCheck />
                </div>
                <div>
                  <span>Total Findings</span>
                  <h2>{totalFindings}</h2>
                </div>
              </div>

              <div className="stat-card">
                <div className="stat-icon red">
                  <AlertTriangle />
                </div>
                <div>
                  <span>Critical Findings</span>
                  <h2>{criticalFindings}</h2>
                </div>
              </div>

              <div className="stat-card">
                <div className="stat-icon green">
                  <Activity />
                </div>
                <div>
                  <span>Latest Risk Score</span>
                  <h2>
                    {selectedScan ? `${selectedScan.riskScore}/100` : "0/100"}
                  </h2>
                </div>
              </div>
            </section>

            <ScanUpload onScanComplete={handleScanComplete} />

            <section className="findings-section">
              <div className="section-heading">
                <div>
                  <h2>Latest Scan Findings</h2>
                  <p>Security issues detected in your infrastructure.</p>
                </div>
              </div>

              {loading ? (
                <p>Loading scan history...</p>
              ) : selectedScan?.findings?.length > 0 ? (
                <div className="findings-grid">
                  {selectedScan.findings.map((finding, index) => (
                    <FindingCard
                      key={`${finding.title}-${index}`}
                      finding={finding}
                    />
                  ))}
                </div>
              ) : (
                <div className="empty-state">
                  <ShieldCheck size={38} />
                  <h3>No security findings yet</h3>
                  <p>Upload a Terraform file to start your first scan.</p>
                </div>
              )}
            </section>
          </>
        )}

        {activePage === "Security Scanner" && (
          <ScanUpload onScanComplete={handleScanComplete} />
        )}

        {activePage === "Scan History" && (
          <section className="history-section">
            <h2>Your Previous Scans</h2>

            {loading ? (
              <p>Loading scan history...</p>
            ) : scans.length > 0 ? (
              <div className="history-list">
                {scans.map((scan) => (
                  <button
                    key={scan._id || scan.id}
                    className="history-item"
                    onClick={() => {
                      setSelectedScan(scan);
                      setActivePage("Dashboard");
                    }}
                  >
                    <div>
                      <strong>{scan.fileName}</strong>
                      <p>
                        {new Date(scan.createdAt).toLocaleString()}
                      </p>
                    </div>

                    <span>Risk: {scan.riskScore}/100</span>
                  </button>
                ))}
              </div>
            ) : (
              <p>No scan history available.</p>
            )}
          </section>
        )}
      </main>
    </div>
  );
}

export default Dashboard;