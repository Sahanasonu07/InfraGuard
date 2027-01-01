const request = require("supertest");
require("dotenv").config();

const mongoose = require("mongoose");
const os = require("node:os");
const jwt = require("jsonwebtoken");
const { MongoMemoryServer } = require("mongodb-memory-server");

const app = require("../app");
const User = require("../models/user");
const Scan = require("../models/Scan");

jest.setTimeout(60000);

let mongoServer;

beforeAll(async () => {
  mongoServer = await MongoMemoryServer.create();

  await mongoose.connect(mongoServer.getUri(), {
    runtimeAdapters: {
      os: os
    }
  });
});

afterEach(async () => {
  await Scan.deleteMany({});
  await User.deleteMany({});
});

afterAll(async () => {
  if (mongoose.connection.readyState !== 0) {
    await mongoose.disconnect();
  }

  if (mongoServer) {
    await mongoServer.stop();
  }
});

// Helper: Create a user and generate JWT
const createAuthToken = async (email) => {
  const user = await User.create({
    name: "Upload Test",
    email,
    password: "TestUser@123"
  });

  return jwt.sign(
    { id: user._id, role: user.role },
    process.env.JWT_SECRET,
    { expiresIn: "1d" }
  );
};

describe("InfraGuard API Tests", () => {

  // TEST 1: API welcome message
  test("GET / should return API welcome message", async () => {
    const response = await request(app).get("/");

    expect(response.statusCode).toBe(200);
    expect(response.body.status).toBe(
      "Server is running successfully"
    );
  });

  // TEST 2: Register a new user
  test("POST /api/auth/register should register a new user", async () => {
    const response = await request(app)
      .post("/api/auth/register")
      .send({
        name: "Test User",
        email: "test@example.com",
        password: "TestUser@123"
      });

    expect(response.statusCode).toBe(201);
  });

  // TEST 3: Reject duplicate email
  test("POST /api/auth/register should reject duplicate email", async () => {
    const user = {
      name: "Test User",
      email: "duplicate@example.com",
      password: "TestUser@123"
    };

    await request(app)
      .post("/api/auth/register")
      .send(user);

    const response = await request(app)
      .post("/api/auth/register")
      .send(user);

    expect(response.statusCode).toBe(409);
  });

  // TEST 4: Reject incorrect password
  test("POST /api/auth/login should reject incorrect password", async () => {
    await request(app)
      .post("/api/auth/register")
      .send({
        name: "Test User",
        email: "login@example.com",
        password: "TestUser@123"
      });

    const response = await request(app)
      .post("/api/auth/login")
      .send({
        email: "login@example.com",
        password: "WrongPassword123"
      });

    expect(response.statusCode).toBe(401);
  });

  // TEST 5: Reject request without JWT token
  test("GET /api/scans/history should reject missing JWT token", async () => {
    const response = await request(app)
      .get("/api/scans/history");

    expect(response.statusCode).toBe(401);
  });

  // TEST 6: Reject invalid JWT token
  test("GET /api/scans/history should reject invalid JWT token", async () => {
    const response = await request(app)
      .get("/api/scans/history")
      .set("Authorization", "Bearer invalid-token");

    expect(response.statusCode).toBe(401);
  });

  // TEST 7: Reject malformed Authorization header
  test("GET /api/scans/history should reject malformed Authorization header", async () => {
    const response = await request(app)
      .get("/api/scans/history")
      .set("Authorization", "InvalidHeader");

    expect(response.statusCode).toBe(401);
  });

  // TEST 8: Reject upload without authentication
  test("POST /api/scans/upload should reject missing JWT token", async () => {
    const response = await request(app)
      .post("/api/scans/upload");

    expect(response.statusCode).toBe(401);
  });

  // TEST 9: Reject upload without a file
  test("POST /api/scans/upload should reject missing file", async () => {
    const token = await createAuthToken("upload@example.com");

    const response = await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${token}`);

    expect(response.statusCode).toBe(400);
  });

  // TEST 10: Reject wrong file extension
  test("POST /api/scans/upload should reject non-Terraform files", async () => {
    const token = await createAuthToken("wrongfile@example.com");

    const response = await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${token}`)
      .attach("file", Buffer.from("test content"), "test.txt");

    expect(response.statusCode).toBe(400);
  });

  // TEST 11: Reject empty Terraform file
  test("POST /api/scans/upload should reject empty Terraform files", async () => {
    const token = await createAuthToken("emptyfile@example.com");

    const response = await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${token}`)
      .attach("file", Buffer.from(""), "empty.tf");

    expect(response.statusCode).toBe(400);
  });

  // TEST 12: Reject files larger than 1 MB
  test("POST /api/scans/upload should reject files larger than 1 MB", async () => {
    const token = await createAuthToken("largefile@example.com");

    const largeFile = Buffer.alloc(1024 * 1024 + 1, "a");

    const response = await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${token}`)
      .attach("file", largeFile, "large.tf");

    expect(response.statusCode).toBe(400);
    expect(response.body.message).toBe(
      "File size must not exceed 1 MB."
    );
  });

  // TEST 13: Reject registration without name
  test("POST /api/auth/register should reject missing name", async () => {
    const response = await request(app)
      .post("/api/auth/register")
      .send({
        email: "noname@example.com",
        password: "TestUser@123"
      });

    expect(response.statusCode).toBe(400);
  });

  // TEST 14: Reject registration without email
  test("POST /api/auth/register should reject missing email", async () => {
    const response = await request(app)
      .post("/api/auth/register")
      .send({
        name: "Test User",
        password: "TestUser@123"
      });

    expect(response.statusCode).toBe(400);
  });

  // TEST 15: Reject registration without password
  test("POST /api/auth/register should reject missing password", async () => {
    const response = await request(app)
      .post("/api/auth/register")
      .send({
        name: "Test User",
        email: "nopassword@example.com"
      });

    expect(response.statusCode).toBe(400);
  });

  // TEST 16: Reject password shorter than 8 characters
  test("POST /api/auth/register should reject short password", async () => {
    const response = await request(app)
      .post("/api/auth/register")
      .send({
        name: "Test User",
        email: "shortpassword@example.com",
        password: "Test123"
      });

    expect(response.statusCode).toBe(400);
  });

  // TEST 17: Successful login
  test("POST /api/auth/login should successfully login with correct credentials", async () => {
    await request(app)
      .post("/api/auth/register")
      .send({
        name: "Login User",
        email: "success@example.com",
        password: "TestUser@123"
      });

    const response = await request(app)
      .post("/api/auth/login")
      .send({
        email: "success@example.com",
        password: "TestUser@123"
      });

    expect(response.statusCode).toBe(200);
    expect(response.body.token).toBeDefined();
  });

  // TEST 18: Login should not expose password
  test("POST /api/auth/login should not return user password", async () => {
    await request(app)
      .post("/api/auth/register")
      .send({
        name: "Login User",
        email: "secure@example.com",
        password: "TestUser@123"
      });

    const response = await request(app)
      .post("/api/auth/login")
      .send({
        email: "secure@example.com",
        password: "TestUser@123"
      });

    expect(response.statusCode).toBe(200);
    expect(response.body.user.password).toBeUndefined();
  });

  // TEST 19: Login should return a valid JWT
  test("POST /api/auth/login should return a verifiable JWT token", async () => {
    await request(app)
      .post("/api/auth/register")
      .send({
        name: "Login User",
        email: "jwt@example.com",
        password: "TestUser@123"
      });

    const response = await request(app)
      .post("/api/auth/login")
      .send({
        email: "jwt@example.com",
        password: "TestUser@123"
      });

    expect(response.statusCode).toBe(200);

    const decoded = jwt.verify(
      response.body.token,
      process.env.JWT_SECRET
    );

    expect(decoded.id).toBeDefined();
  });

  // TEST 20: Valid JWT should access protected API
  test("GET /api/scans/history should allow valid JWT token", async () => {
    await request(app)
      .post("/api/auth/register")
      .send({
        name: "Authorized User",
        email: "authorized@example.com",
        password: "TestUser@123"
      });

    const loginResponse = await request(app)
      .post("/api/auth/login")
      .send({
        email: "authorized@example.com",
        password: "TestUser@123"
      });

    const response = await request(app)
      .get("/api/scans/history")
      .set("Authorization", `Bearer ${loginResponse.body.token}`);

    expect(response.statusCode).toBe(200);
  });

  // TEST 21: Successful Terraform upload
  test("POST /api/scans/upload should successfully scan a Terraform file", async () => {
    const token = await createAuthToken("scan1@example.com");

    const terraformCode = `
      resource "aws_s3_bucket" "safe" {
        bucket = "my-private-bucket"
      }
    `;

    const response = await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${token}`)
      .attach("file", Buffer.from(terraformCode), "safe.tf");

    expect(response.statusCode).toBe(201);
    expect(response.body.scan.fileName).toBe("safe.tf");
    expect(response.body.scan.status).toBe("Completed");
  });

  // TEST 22: Scan should be saved in MongoDB
  test("POST /api/scans/upload should save scan result in MongoDB", async () => {
    const token = await createAuthToken("scan2@example.com");

    const terraformCode = `
      resource "aws_ebs_volume" "test" {
        availability_zone = "us-east-1a"
        size              = 10
        encrypted         = false
      }
    `;

    const response = await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${token}`)
      .attach("file", Buffer.from(terraformCode), "volume.tf");

    expect(response.statusCode).toBe(201);

    const savedScan = await Scan.findOne({
      fileName: "volume.tf"
    });

    expect(savedScan).not.toBeNull();
    expect(savedScan.status).toBe("Completed");
    expect(savedScan.riskScore).toBe(response.body.scan.riskScore);
  });

  // TEST 23: Retrieve scan history
  test("GET /api/scans/history should return logged-in user's scans", async () => {
    const token = await createAuthToken("history@example.com");

    const terraformCode = `
      resource "aws_s3_bucket" "safe" {
        bucket = "history-private-bucket"
      }
    `;

    await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${token}`)
      .attach("file", Buffer.from(terraformCode), "history.tf");

    const response = await request(app)
      .get("/api/scans/history")
      .set("Authorization", `Bearer ${token}`);

    expect(response.statusCode).toBe(200);
    expect(response.body.totalScans).toBe(1);
    expect(response.body.scans).toHaveLength(1);
    expect(response.body.scans[0].fileName).toBe("history.tf");
  });

  // TEST 24: Users should only see their own scans
  test("GET /api/scans/history should not return another user's scans", async () => {
    const userOneToken = await createAuthToken("userone@example.com");
    const userTwoToken = await createAuthToken("usertwo@example.com");

    const terraformCode = `
      resource "aws_s3_bucket" "safe" {
        bucket = "private-user-bucket"
      }
    `;

    await request(app)
      .post("/api/scans/upload")
      .set("Authorization", `Bearer ${userOneToken}`)
      .attach("file", Buffer.from(terraformCode), "user-one.tf");

    const response = await request(app)
      .get("/api/scans/history")
      .set("Authorization", `Bearer ${userTwoToken}`);

    expect(response.statusCode).toBe(200);
    expect(response.body.totalScans).toBe(0);
    expect(response.body.scans).toHaveLength(0);
  });

  // TEST 25: Scan history should be newest first
  test("GET /api/scans/history should return newest scans first", async () => {
    const token = await createAuthToken("sorting@example.com");

    const firstScan = await Scan.create({
      user: jwt.verify(token, process.env.JWT_SECRET).id,
      fileName: "older.tf",
      riskScore: 10,
      findings: [],
      status: "Completed",
      createdAt: new Date("2026-01-01T10:00:00Z")
    });

    const secondScan = await Scan.create({
      user: jwt.verify(token, process.env.JWT_SECRET).id,
      fileName: "newer.tf",
      riskScore: 20,
      findings: [],
      status: "Completed",
      createdAt: new Date("2026-01-02T10:00:00Z")
    });

    const response = await request(app)
      .get("/api/scans/history")
      .set("Authorization", `Bearer ${token}`);

    expect(response.statusCode).toBe(200);
    expect(response.body.totalScans).toBe(2);
    expect(response.body.scans[0].fileName).toBe("newer.tf");
    expect(response.body.scans[1].fileName).toBe("older.tf");
  });

});