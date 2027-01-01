# InfraGuard – Cloud Infrastructure Security & DevSecOps Analyzer

A MERN-based web application that analyzes AWS Terraform configurations and identifies potential cloud infrastructure security vulnerabilities. InfraGuard helps developers detect misconfigurations and understand how to remediate them before deploying infrastructure.

## 🌐 Live Demo

- **Frontend:** https://infraguard-psi.vercel.app
- **Backend API:** https://infraguard-api-kqoz.onrender.com

## 📌 Project Overview

InfraGuard is a Cloud Security and DevSecOps analyzer built using the MERN stack. Users can upload Terraform (`.tf`) files, scan AWS infrastructure configurations, identify security risks, view severity levels, and receive remediation recommendations.

The application provides user authentication and scan history, allowing users to securely access their previous scan results.

**Note:** InfraGuard analyzes Terraform configuration files. It does not execute Terraform commands or deploy infrastructure.

## ✨ Features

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

## 🔐 Security Checks

InfraGuard currently checks for the following AWS infrastructure risks:

| Security Check | Severity |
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

## 🛠️ Technology Stack

**Frontend**
- React.js
- HTML5, CSS3, JavaScript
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
- Git and GitHub
- Visual Studio Code
- CodeZero VS Code extension

**Deployment**
- Vercel – Frontend hosting
- Render – Backend hosting
- MongoDB Atlas – Cloud database

## 🏗️ Project Architecture

```text
InfraGuard/
│
├── backend/
│   ├── controllers/
│   ├── middleware/
│   ├── models/
│   ├── routes/
│   ├── services/
│   │   └── terraformScanner.js
│   ├── tests/
│   │   ├── api.test.js
│   │   └── terraformScanner.test.js
│   ├── app.js
│   ├── server.js
│   └── package.json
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

## 🚀 Installation and Setup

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

Replace the placeholder values with your own credentials. Never commit your `.env` file to GitHub.

Start the backend:

```bash
npm start
```

### 3. Frontend Setup

Open a second terminal:

```bash
cd frontend
npm install
```

Create a `.env` file inside the `frontend` folder:

```env
VITE_API_URL=http://localhost:5001/api
```

Start the frontend:

```bash
npm run dev
```

Open the application at:

```text
http://localhost:5173/
```

## ☁️ Deployment

InfraGuard is deployed using separate frontend and backend hosting services.

**Frontend – Vercel**
- Hosted as a Vite application.
- Root directory: `frontend`.
- Build command: `npm run build`.
- Output directory: `dist`.
- Environment variable: `VITE_API_URL`.

**Backend – Render**
- Hosted as a Node.js web service.
- Root directory: `backend`.
- Build command: `npm install`.
- Start command: `npm start`.

**Database – MongoDB Atlas**
- Stores user accounts and scan history.
- Backend connects to the cloud database using the `MONGO_URI` environment variable.

Keep database credentials and JWT secrets in the backend hosting environment. Never expose them in frontend environment variables or commit them to GitHub.

**Note:** Render's free service may take some time to respond after periods of inactivity.

## 🔗 API Endpoints

Backend base URL:

```text
https://infraguard-api-kqoz.onrender.com
```

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/auth/register` | Register a user |
| POST | `/api/auth/login` | Authenticate a user |
| POST | `/api/scans/upload` | Upload and scan a Terraform file |
| GET | `/api/scans/history` | Retrieve authenticated user's scan history |

Protected scan endpoints require a valid JWT Bearer token.

The upload endpoint accepts a multipart form-data field named `file`.

## 🧪 Testing

Automated backend tests are implemented using Jest and Supertest.

Run the test suite:

```bash
cd backend
npm test
```

**Latest test results:**

- Test suites passed: 2
- Tests passed: 50
- Failed tests: 0

The tests cover API functionality and Terraform security scanning, including SSH detection, IPv4 and IPv6 public access, comments, heredoc content, AWS security rules, and risk score limits.

## ✅ Deployment Verification

The deployed application was manually checked for the following features:

- User registration
- User login
- Dashboard loading
- Terraform security scanning
- Scan history display

The frontend and backend deployments were completed successfully.

## 📂 Sample Scan

A sample Terraform configuration is available at:

```text
backend/sample-insecure.tf
```

Use this file to test the scanner and view detected infrastructure security findings.

## 🤖 CodeZero – AI-Assisted Development Experience

The CodeZero VS Code extension was used as an AI-assisted development and code-review tool during the project.

Activities performed:

1. Repository exploration and understanding the project architecture.
2. Reviewing Terraform SSH detection and investigating false-positive scenarios involving multiple ingress blocks.
3. Investigating IPv6 public access detection and port-specific matching.
4. Identifying missing test scenarios, including comments, heredoc content, and risk score boundaries.
5. Independently reviewing changes and running Jest tests to verify the results.

CodeZero supported analysis and development decisions. Implementation and test results were independently reviewed and verified.

## ⚠️ Current Limitations

- The scanner uses custom Terraform text and block parsing rather than a complete HCL parser.
- Complex Terraform expressions and uncommon syntax may not be fully interpreted.
- The current scanner focuses on selected AWS security misconfigurations.
- Terraform files are analyzed but never executed or deployed.
- The upload limit is 1 MB per file.
- JWT authentication currently uses browser local storage, which is a limitation for production security.

## 🔮 Future Enhancements

- Integrate a complete Terraform HCL parser.
- Expand AWS security rules and resource coverage.
- Add downloadable PDF security reports.
- Add more comprehensive frontend and integration tests.
- Introduce CI/CD integration for automated infrastructure security checks.
- Improve authentication and production security controls.

## 📸 Application Screenshots

### 1. Sign Up
![Sign Up](./screenshots/Signup.jpg)

### 2. Sign In
![Sign In](./screenshots/Signin.jpg)

### 3. Dashboard
![Dashboard](./screenshots/Dashboard.jpg)

### 4. Security Scanner
![Security Scanner](./screenshots/Security%20Scanner.jpg)

### 5. Scan History
![Scan History](./screenshots/Scan%20History.jpg)

### 6. Scan Findings
![Scan Findings](./screenshots/Scan%20Findings.jpg)

## 👩‍💻 Author

**Sahana Ravi**

- GitHub: https://github.com/Sahanasonu07
- LinkedIn: https://linkedin.com/in/sahanaravi07

---

**Project:** InfraGuard – Cloud Infrastructure Security & DevSecOps Analyzer

**Status:** Developed, tested, and deployed.
