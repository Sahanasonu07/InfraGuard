const { analyzeTerraform } = require("../services/terraformScanner");

describe("InfraGuard Terraform Security Scanner", () => {
  test("should detect unrestricted SSH access", () => {
    const terraformCode = `
      resource "aws_security_group" "test" {
        ingress {
          from_port = 22
          to_port = 22
          protocol = "tcp"
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unrestricted SSH Access"
    )).toBe(true);
  });

  test("should not report SSH when another ingress rule is public", () => {
    const terraformCode = `
      resource "aws_security_group" "test" {
        ingress {
          from_port = 22
          to_port = 22
          cidr_blocks = ["10.0.0.0/8"]
        }
        ingress {
          from_port = 80
          to_port = 80
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unrestricted SSH Access"
    )).toBe(false);
  });

  test("should detect SSH open to all IPv6 addresses", () => {
    const terraformCode = `
      resource "aws_security_group" "test" {
        ingress {
          from_port = 22
          to_port = 22
          ipv6_cidr_blocks = ["::/0"]
        }
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unrestricted SSH Access"
    )).toBe(true);
  });

  test("should not report port 2200 as unrestricted SSH", () => {
    const terraformCode = `
      resource "aws_security_group" "test" {
        ingress {
          from_port = 2200
          to_port = 2200
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unrestricted SSH Access"
    )).toBe(false);
  });

  test("should not detect SSH from a Terraform comment", () => {
    const terraformCode = `
      resource "aws_security_group" "test" {
        # ingress {
        #   from_port = 22
        #   to_port = 22
        #   cidr_blocks = ["0.0.0.0/0"]
        # }
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unrestricted SSH Access"
    )).toBe(false);
  });

  test("should not detect SSH from a heredoc string", () => {
    const terraformCode = `
      resource "aws_security_group" "test" {
        description = <<EOT
        ingress {
          from_port = 22
          to_port = 22
          cidr_blocks = ["0.0.0.0/0"]
        }
        EOT
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unrestricted SSH Access"
    )).toBe(false);
  });

  test("should detect unencrypted EBS volumes", () => {
    const terraformCode = `
      resource "aws_ebs_volume" "test" {
        encrypted = false
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unencrypted EBS Volume"
    )).toBe(true);
  });

  test("should detect S3 public access risk", () => {
    const terraformCode = `
      resource "aws_s3_bucket_public_access_block" "test" {
        block_public_acls = false
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "S3 Public Access Risk"
    )).toBe(true);
  });

  test("should detect public S3 ACL", () => {
    const terraformCode = `
      resource "aws_s3_bucket_acl" "test" {
        acl = "public-read"
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Public S3 ACL"
    )).toBe(true);
  });

  test("should detect unencrypted RDS databases", () => {
    const terraformCode = `
      resource "aws_db_instance" "test" {
        storage_encrypted = false
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Unencrypted RDS Database"
    )).toBe(true);
  });

  test("should detect publicly accessible RDS databases", () => {
    const terraformCode = `
      resource "aws_db_instance" "test" {
        publicly_accessible = true
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings.some(
      (finding) => finding.title === "Publicly Accessible RDS"
    )).toBe(true);
  });

  test("should cap risk score at 100", () => {
    const terraformCode = `
      resource "aws_security_group" "one" {
        ingress {
          from_port = 22
          to_port = 22
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
      resource "aws_security_group" "two" {
        ingress {
          from_port = 22
          to_port = 22
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
      resource "aws_security_group" "three" {
        ingress {
          from_port = 22
          to_port = 22
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
      resource "aws_security_group" "four" {
        ingress {
          from_port = 22
          to_port = 22
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
      resource "aws_security_group" "five" {
        ingress {
          from_port = 22
          to_port = 22
          cidr_blocks = ["0.0.0.0/0"]
        }
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.riskScore).toBe(100);
    expect(result.totalFindings).toBe(5);
    expect(result.findings).toHaveLength(5);
  });

  test("should return zero risk for safe Terraform configuration", () => {
    const terraformCode = `
      resource "aws_ebs_volume" "safe" {
        encrypted = true
      }
    `;

    const result = analyzeTerraform(terraformCode);

    expect(result.findings).toHaveLength(0);
    expect(result.riskScore).toBe(0);
    expect(result.totalFindings).toBe(0);
  });

  test("should return an empty result for empty Terraform code", () => {
    const result = analyzeTerraform("");

    expect(result.findings).toHaveLength(0);
    expect(result.riskScore).toBe(0);
    expect(result.totalFindings).toBe(0);
  });
});