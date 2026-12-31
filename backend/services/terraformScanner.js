// Remove Terraform comments and heredoc content before scanning.
function cleanTerraformCode(terraformCode) {
  let cleaned = "";
  let index = 0;
  let inString = false;
  let escaped = false;

  while (index < terraformCode.length) {
    // Ignore heredoc content.
    if (!inString && terraformCode.startsWith("<<", index)) {
      const heredocMatch = terraformCode
        .slice(index)
        .match(/^<<-?\s*([A-Za-z_][A-Za-z0-9_]*)/);

      if (heredocMatch) {
        const marker = heredocMatch[1];
        const contentStart = index + heredocMatch[0].length;
        const remaining = terraformCode.slice(contentStart);
        const markerPattern = new RegExp(
          `^[\\t ]*${marker}[\\t ]*(?:\\r?\\n|$)`,
          "m"
        );
        const endMatch = markerPattern.exec(remaining);

        if (endMatch) {
          const endIndex = contentStart + endMatch.index + endMatch[0].length;
          cleaned += " ".repeat(endIndex - index);
          index = endIndex;
          continue;
        }
      }
    }

    const char = terraformCode[index];
    const next = terraformCode[index + 1];

    if (inString) {
      cleaned += char;

      if (escaped) {
        escaped = false;
      } else if (char === "\\") {
        escaped = true;
      } else if (char === '"') {
        inString = false;
      }

      index++;
      continue;
    }

    // Preserve quoted strings.
    if (char === '"') {
      inString = true;
      cleaned += char;
      index++;
      continue;
    }

    // Remove # comments.
    if (char === "#") {
      while (index < terraformCode.length &&
             terraformCode[index] !== "\n") {
        cleaned += " ";
        index++;
      }
      continue;
    }

    // Remove // comments.
    if (char === "/" && next === "/") {
      while (index < terraformCode.length &&
             terraformCode[index] !== "\n") {
        cleaned += " ";
        index++;
      }
      continue;
    }

    // Remove /* ... */ comments.
    if (char === "/" && next === "*") {
      cleaned += "  ";
      index += 2;

      while (
        index < terraformCode.length &&
        !(terraformCode[index] === "*" &&
          terraformCode[index + 1] === "/")
      ) {
        cleaned += terraformCode[index] === "\n" ? "\n" : " ";
        index++;
      }

      if (index < terraformCode.length) {
        cleaned += "  ";
        index += 2;
      }

      continue;
    }

    cleaned += char;
    index++;
  }

  return cleaned;
}

function getResourceBlocks(terraformCode, resourceType) {
  const blocks = [];

  const pattern = new RegExp(
    `resource\\s+"${resourceType}"\\s+"[^"]+"\\s*\\{`,
    "g"
  );

  let match;

  while ((match = pattern.exec(terraformCode)) !== null) {
    let depth = 1;
    let index = pattern.lastIndex;
    let inString = false;
    let escaped = false;

    for (; index < terraformCode.length && depth > 0; index++) {
      const char = terraformCode[index];

      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (char === "\\") {
          escaped = true;
        } else if (char === '"') {
          inString = false;
        }
        continue;
      }

      if (char === '"') {
        inString = true;
      } else if (char === "{") {
        depth++;
      } else if (char === "}") {
        depth--;
      }
    }

    blocks.push(terraformCode.slice(pattern.lastIndex, index - 1));
    pattern.lastIndex = index;
  }

  return blocks;
}

function getIngressBlocks(securityGroupBlock) {
  const blocks = [];
  const pattern = /\bingress\s*\{/g;
  let match;

  while ((match = pattern.exec(securityGroupBlock)) !== null) {
    let depth = 1;
    let index = pattern.lastIndex;
    let inString = false;
    let escaped = false;

    for (; index < securityGroupBlock.length && depth > 0; index++) {
      const char = securityGroupBlock[index];

      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (char === "\\") {
          escaped = true;
        } else if (char === '"') {
          inString = false;
        }
        continue;
      }

      if (char === '"') {
        inString = true;
      } else if (char === "{") {
        depth++;
      } else if (char === "}") {
        depth--;
      }
    }

    blocks.push(
      securityGroupBlock.slice(pattern.lastIndex, index - 1)
    );

    pattern.lastIndex = index;
  }

  return blocks;
}

function analyzeTerraform(terraformCode) {
  const findings = [];

  // Clean comments and heredoc content before security analysis.
  terraformCode = cleanTerraformCode(terraformCode);

  function addFinding(title, description, severity, resource, recommendation) {
    findings.push({
      title,
      description,
      severity,
      resource,
      recommendation
    });
  }

  // RULE 1: S3 PUBLIC ACCESS RISK
  getResourceBlocks(
    terraformCode,
    "aws_s3_bucket_public_access_block"
  ).forEach((block) => {
    if (
      /block_public_acls\s*=\s*false/.test(block) ||
      /block_public_policy\s*=\s*false/.test(block) ||
      /ignore_public_acls\s*=\s*false/.test(block) ||
      /restrict_public_buckets\s*=\s*false/.test(block)
    ) {
      addFinding(
        "S3 Public Access Risk",
        "The S3 bucket public access protection is disabled.",
        "Critical",
        "aws_s3_bucket_public_access_block",
        "Enable all S3 public access block settings."
      );
    }
  });

  // RULE 2: PUBLIC S3 ACL
  getResourceBlocks(terraformCode, "aws_s3_bucket_acl").forEach((block) => {
    if (/acl\s*=\s*"public-read(?:-write)?"/.test(block)) {
      addFinding(
        "Public S3 ACL",
        "The S3 bucket has a public access control list.",
        "Critical",
        "aws_s3_bucket_acl",
        "Remove public ACL permissions and use private access."
      );
    }
  });

  // RULE 3: SSH OPEN TO THE INTERNET
  getResourceBlocks(terraformCode, "aws_security_group").forEach((block) => {
    const ingressBlocks = getIngressBlocks(block);

    ingressBlocks.forEach((ingress) => {
      const hasSSHPort =
        /\bfrom_port\s*=\s*22\b/.test(ingress) &&
        /\bto_port\s*=\s*22\b/.test(ingress);

      const hasPublicAccess =
        /0\.0\.0\.0\/0/.test(ingress) ||
        /::\/0/.test(ingress);

      if (hasSSHPort && hasPublicAccess) {
        addFinding(
          "Unrestricted SSH Access",
          "SSH access is allowed from every IPv4 or IPv6 address.",
          "Critical",
          "aws_security_group",
          "Restrict SSH access to trusted IP addresses."
        );
      }
    });
  });

  // RULE 4: UNENCRYPTED EBS VOLUME
  getResourceBlocks(terraformCode, "aws_ebs_volume").forEach((block) => {
    if (/encrypted\s*=\s*false/.test(block)) {
      addFinding(
        "Unencrypted EBS Volume",
        "An EBS volume has encryption explicitly disabled.",
        "High",
        "aws_ebs_volume",
        "Enable EBS encryption using encrypted = true."
      );
    }
  });

  // RULE 5 AND 6: RDS SECURITY
  getResourceBlocks(terraformCode, "aws_db_instance").forEach((block) => {
    if (/storage_encrypted\s*=\s*false/.test(block)) {
      addFinding(
        "Unencrypted RDS Database",
        "RDS storage encryption is explicitly disabled.",
        "High",
        "aws_db_instance",
        "Enable storage encryption for the database."
      );
    }

    if (/publicly_accessible\s*=\s*true/.test(block)) {
      addFinding(
        "Publicly Accessible RDS",
        "The RDS instance is configured for public accessibility.",
        "High",
        "aws_db_instance",
        "Set publicly_accessible = false and use private networking."
      );
    }
  });

  // RISK SCORE CALCULATION
  const weights = {
    Critical: 25,
    High: 15,
    Medium: 10,
    Low: 5
  };

  const totalRisk = findings.reduce(
    (total, finding) => total + weights[finding.severity],
    0
  );

  const riskScore = Math.min(totalRisk, 100);

  return {
    riskScore,
    totalFindings: findings.length,
    findings
  };
}

module.exports = { analyzeTerraform };