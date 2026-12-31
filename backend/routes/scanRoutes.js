const express = require("express");

const router = express.Router();

const authMiddleware = require("../middleware/authMiddleware");
const upload = require("../middleware/uploadMiddleware");

const {
  uploadAndScan,
  getScanHistory
} = require("../controllers/scanController");

// Upload Terraform file and perform security scan
router.post(
  "/upload",
  authMiddleware,
  upload.handleUpload,
  uploadAndScan
);

// Get logged-in user's scan history
router.get(
  "/history",
  authMiddleware,
  getScanHistory
);

module.exports = router;