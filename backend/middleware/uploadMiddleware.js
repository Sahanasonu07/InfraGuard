const multer = require("multer");
const path = require("path");

// Store uploaded files in memory
const storage = multer.memoryStorage();

// Validate uploaded Terraform files
const fileFilter = (req, file, cb) => {
  const extension = path.extname(file.originalname).toLowerCase();

  if (extension !== ".tf") {
    return cb(
      new Error("Only Terraform (.tf) files are allowed.")
    );
  }

  cb(null, true);
};

// Configure upload restrictions
const upload = multer({
  storage,
  fileFilter,
  limits: {
    fileSize: 1024 * 1024, // Maximum 1 MB
    files: 1
  }
});

// Handle Multer errors consistently
const handleUpload = (req, res, next) => {
  upload.single("file")(req, res, (err) => {
    if (err instanceof multer.MulterError) {
      if (err.code === "LIMIT_FILE_SIZE") {
        return res.status(400).json({
          message: "File size must not exceed 1 MB."
        });
      }

      if (err.code === "LIMIT_FILE_COUNT") {
        return res.status(400).json({
          message: "Only one Terraform file can be uploaded at a time."
        });
      }

      return res.status(400).json({
        message: err.message
      });
    }

    if (err) {
      return res.status(400).json({
        message: err.message
      });
    }

    next();
  });
};

module.exports = upload;
module.exports.handleUpload = handleUpload;