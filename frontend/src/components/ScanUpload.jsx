import { useState } from "react";
import { UploadCloud, FileCode, ShieldCheck } from "lucide-react";
import API from "../services/api";

function ScanUpload({ onScanComplete }) {
  const [file, setFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleScan = async () => {
    if (!file) {
      setError("Please select a Terraform file first.");
      return;
    }

    if (!file.name.toLowerCase().endsWith(".tf")) {
      setError("Only Terraform (.tf) files are allowed.");
      return;
    }

    if (file.size === 0) {
      setError("Terraform file cannot be empty.");
      return;
    }

    if (file.size > 1024 * 1024) {
      setError("File size must not exceed 1 MB.");
      return;
    }

    setError("");
    setLoading(true);

    try {
      const formData = new FormData();
      formData.append("file", file, file.name);

      const token = localStorage.getItem("infraguard_token");

      if (!token) {
        setError("Please log in again before uploading.");
        return;
      }

      const response = await API.post("/scans/upload", formData, {
        headers: {
          Authorization: `Bearer ${token}`,
          "Content-Type": "multipart/form-data"
        }
      });

      if (response.data && response.data.scan) {
        onScanComplete(response.data.scan);
        setFile(null);
      } else {
        setError("Scan completed, but no scan result was returned.");
      }
    } catch (err) {
      console.error("Terraform upload error:", err.response?.data || err);

      setError(
        err.response?.data?.message ||
        "Security scan failed. Please try again."
      );
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="scan-upload-card">
      <div className="section-heading">
        <div>
          <h2>Terraform Security Scanner</h2>
          <p>
            Upload your infrastructure configuration for security analysis.
          </p>
        </div>
        <ShieldCheck size={28} />
      </div>

      <label className="upload-area">
        <UploadCloud size={42} />

        <strong>
          {file ? file.name : "Choose your Terraform file"}
        </strong>

        <span>Select a .tf file (maximum 1 MB)</span>

        <input
          type="file"
          accept=".tf"
          hidden
          onChange={(e) => {
            const selectedFile = e.target.files?.[0] || null;
            setFile(selectedFile);
            setError("");
          }}
        />
      </label>

      {file && (
        <div className="selected-file">
          <FileCode size={20} />
          <span>{file.name}</span>
        </div>
      )}

      {error && (
        <p className="error-message" role="alert">
          {error}
        </p>
      )}

      <button
        className="scan-button"
        onClick={handleScan}
        disabled={loading || !file}
      >
        {loading ? "Analyzing Infrastructure..." : "Start Security Scan"}
      </button>
    </div>
  );
}

export default ScanUpload;