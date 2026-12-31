const fs = require("fs");
const path = require("path");

const { analyzeTerraform } = require("./services/terraformScanner");

const filePath = path.join(__dirname, "sample-insecure.tf");

const terraformCode = fs.readFileSync(filePath, "utf8");

const result = analyzeTerraform(terraformCode);

console.log("\n========== INFRAGUARD SECURITY SCAN ==========\n");
console.log("Risk Score:", result.riskScore, "/ 100");
console.log("Total Findings:", result.totalFindings);

console.log("\nSecurity Findings:\n");

result.findings.forEach((finding, index) => {
  console.log(`${index + 1}. ${finding.title}`);
  console.log("Severity:", finding.severity);
  console.log("Resource:", finding.resource);
  console.log("Description:", finding.description);
  console.log("Recommendation:", finding.recommendation);
  console.log("--------------------------------------");
});