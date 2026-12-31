const mongoose = require("mongoose");

const scanSchema = new mongoose.Schema(
  {
    user: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true
    },

    fileName: {
      type: String,
      required: true
    },

    riskScore: {
      type: Number,
      default: 0,
      min: 0,
      max: 100
    },

    findings: [
      {
        title: String,
        description: String,
        severity: {
          type: String,
          enum: ["Critical", "High", "Medium", "Low"]
        },
        resource: String,
        recommendation: String
      }
    ],

    status: {
      type: String,
      enum: ["Completed", "Failed"],
      default: "Completed"
    }
  },
  {
    timestamps: true
  }
);

module.exports = mongoose.model("Scan", scanSchema);