const Scan = require("../models/Scan");
const { analyzeTerraform } = require("../services/terraformScanner");

// Upload and scan Terraform file
exports.uploadAndScan = async (req, res) => {
  try {
    // Check uploaded file
    if (!req.file) {
      return res.status(400).json({
        message: "Please upload a Terraform (.tf) file."
      });
    }

    // Read Terraform file as text
    const terraformCode = req.file.buffer.toString("utf8");

    if (!terraformCode.trim()) {
      return res.status(400).json({
        message: "The uploaded Terraform file is empty."
      });
    }

    // Run security analysis
    const analysisResult = analyzeTerraform(terraformCode);

    // Save scan result in MongoDB
    const scan = await Scan.create({
      user: req.user._id,
      fileName: req.file.originalname,
      riskScore: analysisResult.riskScore,
      findings: analysisResult.findings,
      status: "Completed"
    });

    // Send response
    return res.status(201).json({
      message: "Terraform security scan completed successfully.",
      scan: {
        id: scan._id,
        fileName: scan.fileName,
        riskScore: scan.riskScore,
        totalFindings: analysisResult.totalFindings,
        findings: scan.findings,
        status: scan.status,
        createdAt: scan.createdAt
      }
    });

  } catch (error) {
    console.error("Scan error:", error);

    return res.status(500).json({
      message: "Terraform security scan failed."
    });
  }
};

// Get logged-in user's scan history
exports.getScanHistory = async (req, res) => {
  try {
    const scans = await Scan.find({
      user: req.user._id
    }).sort({ createdAt: -1 });

    return res.status(200).json({
      message: "Scan history retrieved successfully.",
      totalScans: scans.length,
      scans
    });

  } catch (error) {
    console.error("Scan history error:", error);

    return res.status(500).json({
      message: "Unable to retrieve scan history."
    });
  }
};