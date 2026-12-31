const express = require("express");
const cors = require("cors");

const authRoutes = require("./routes/authRoutes");
const scanRoutes = require("./routes/scanRoutes");

const app = express();

app.use(cors());
app.use(express.json());

app.use("/api/auth", authRoutes);
app.use("/api/scans", scanRoutes);

app.get("/", (req, res) => {
  res.json({
    message: "Welcome to InfraGuard API",
    status: "Server is running successfully"
  });
});

module.exports = app;