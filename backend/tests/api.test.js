const request = require("supertest");
const mongoose = require("mongoose");
const os = require("node:os");
const { MongoMemoryServer } = require("mongodb-memory-server");

const app = require("../app");
const User = require("../models/user");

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

});