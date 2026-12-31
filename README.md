# InfraGuard – Cloud Infrastructure Security & DevSecOps Analyzer

A MERN-based web application that analyzes AWS Terraform configurations and identifies potential cloud infrastructure security vulnerabilities. InfraGuard helps developers detect misconfigurations and understand how to remediate them before deploying infrastructure.

## Project Overview

InfraGuard is a Cloud Security and DevSecOps analyzer built using the MERN stack. Users can upload Terraform (`.tf`) files, scan AWS infrastructure configurations, identify security risks, view severity levels, and receive remediation recommendations.

The application also provides user authentication and scan history, allowing users to securely access their previous scan results.

**Important:** InfraGuard analyzes Terraform configuration files. It does not execute Terraform commands or deploy infrastructure.

## Features

- User registration and login with JWT authentication.
- Secure Terraform file upload (`.tf` only).
- Terraform security configuration scanning.
- Detection of common AWS security misconfigurations.
- Risk severity classification: Critical, High, Medium, and Low.
- Risk score calculation (0–100).
- Remediation recommendations for detected issues.
- Scan history stored in MongoDB.
- User-specific scan history and data isolation.
- File validation, error handling, and upload size restrictions.
- Responsive dashboard for viewing scan results.

## Security Checks

InfraGuard currently checks for the following AWS infrastructure risks:

| Security check | Severity |
|---|---|
| S3 public access protection disabled | Critical |
| Unrestricted SSH access (`0.0.0.0/0` or `::/0`) | Critical |
| Public-read or public-read-write S3 ACL | High |
| Unencrypted EBS volumes | High |
| Unencrypted RDS storage | High |
| Publicly accessible RDS instances | High |

### Risk Score

The prototype calculates a risk score using severity-based weights:

- Critical: 25 points
- High: 15 points
- Medium: 10 points
- Low: 5 points

The total score is capped at 100.

## Technology Stack

**Frontend**
- React.js
- HTML5
- CSS3
- JavaScript
- Axios
- Vite
- Lucide React

**Backend**
- Node.js
- Express.js
- REST APIs
- JWT Authentication
- bcryptjs
- Multer

**Database**
- MongoDB
- Mongoose
- MongoDB Atlas

**Testing and Development**
- Jest
- Supertest
- MongoDB Memory Server
- CodeZero VS Code extension
- Git and GitHub
- Visual Studio Code

## Project Architecture

```text
InfraGuard/
│
├── backend/
│   ├── controllers/
│   │   ├── authcontroller.js
│   │   └── scanController.js
│   │
│   ├── middleware/
│   │   ├── authMiddleware.js
│   │   └── uploadMiddleware.js
│   │
│   ├── models/
│   │   ├── user.js
│   │   └── Scan.js
│   │
│   ├── routes/
│   │   ├── authRoutes.js
│   │   └── scanRoutes.js
│   │
│   ├── services/
│   │   └── terraformScanner.js
│   │
│   ├── tests/
│   │   ├── api.test.js
│   │   └── terraformScanner.test.js
│   │
│   ├── app.js
│   ├── server.js
│   ├── package.json
│   └── sample-insecure.tf
│
└── frontend/
    ├── public/
    └── src/
        ├── assets/
        ├── components/
        ├── context/
        ├── pages/
        ├── services/
        ├── App.jsx
        └── main.jsx
```

## Installation and Setup

### Prerequisites

- Node.js and npm
- MongoDB Atlas account or MongoDB instance
- Git
- Visual Studio Code

### 1. Clone the Repository

```bash
git clone https://github.com/Sahanasonu07/InfraGuard.git
cd InfraGuard
```

### 2. Backend Setup

```bash
cd backend
npm install
```

Create a `.env` file inside the `backend` folder:

```env
PORT=5001
MONGO_URI=your_mongodb_connection_string
JWT_SECRET=your_secure_random_secret
```

Replace the placeholder values with your own MongoDB connection string and a strong secret. Never commit this file to GitHub.

Start the backend:

```bash
node server.js
```

Expected output:

```text
MongoDB connected successfully!
InfraGuard server running on port 5001
```

### 3. Frontend Setup

Open a second terminal:

```bash
cd frontend
npm install
npm run dev
```

Open the application:

http://localhost:5173/

## API Endpoints

Base URL: `http://localhost:5001`

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/register` | Register a user |
| POST | `/api/auth/login` | Authenticate a user |
| POST | `/api/scans/upload` | Upload and scan a Terraform file |
| GET | `/api/scans/history` | Retrieve authenticated user's scan history |

Protected scan endpoints require a valid JWT Bearer token.

The upload endpoint accepts a multipart form-data field named `file`.

## Testing

Automated tests are implemented using Jest and Supertest.

Run the backend test suite:

```bash
cd backend
npm test
```

**Latest test results:**

- Test suites passed: 2
- Total tests passed: 18
- Failed tests: 0

The tests cover API functionality and Terraform security scanning, including SSH detection, IPv4 and IPv6 public access, comments, heredoc content, AWS security rules, and risk score limits.

## Sample Scan

A sample Terraform configuration is available at:

`backend/sample-insecure.tf`

Use this file to test the scanner and view detected infrastructure security findings.

## CodeZero – AI-Assisted Development Experience

The CodeZero VS Code extension was used as an AI-assisted development and code-review tool during the project.

Activities performed:

1. **Repository exploration:** Used CodeZero to explore the project structure and understand the existing application architecture.
2. **Security scanner review:** Used CodeZero to review Terraform SSH detection and identify a potential false-positive scenario involving multiple ingress blocks.
3. **Security edge cases:** Used CodeZero recommendations to investigate IPv6 public access detection and port-specific matching.
4. **Test planning:** Used CodeZero to identify missing test scenarios, including comments, heredoc content, and risk score boundaries.
5. **Independent verification:** Reviewed and applied the necessary changes manually, then ran the Jest test suite to verify the results.

CodeZero supported analysis and development decisions. The implementation and test results were independently reviewed and verified.

## Current Limitations

- The scanner uses custom Terraform text and block parsing rather than a complete HCL parser.
- Complex Terraform expressions and uncommon syntax may not be fully interpreted.
- The current scanner focuses on selected AWS security misconfigurations.
- Terraform files are analyzed but never executed or deployed.
- The upload limit is 1 MB per file.
- JWT authentication currently uses browser local storage, which is a limitation for production security.

## Future Enhancements

- Integrate a complete Terraform HCL parser.
- Expand AWS security rules and resource coverage.
- Add downloadable PDF security reports.
- Add more comprehensive frontend and integration tests.
- Introduce CI/CD integration for automated infrastructure security checks.
- Improve authentication and production security controls.

## Application Screenshots

### 1. Sign Up
![Sign Up](screenshots/signup.jpg)

### 2. Sign In
![Sign In](screenshots/signin.jpg)

### 3. Dashboard
![Dashboard](screenshots/dashboard.jpg)

### 4. Security Scanner
![Security Scanner](screenshots/security-scanner.jpg)

### 5. Scan History
![Scan History](screenshots/scan-history.jpg)

### 6. Scan Findings
![Scan Findings](screenshots/scan-findings.jpg)



## Author

**Sahana Ravi**

GitHub: https://github.com/Sahanasonu07

LinkedIn: https://linkedin.com/in/sahanaravi07

---

**Project:** InfraGuard – Cloud Infrastructure Security & DevSecOps Analyzer

**Status:** Development and testing completed for the current prototype.
