const express = require("express");
const path = require("path");
const fs = require("fs");
const multer = require("multer");
const { scanFile, scanFileStatus } = require("../controllers/scanController.js");
const { verifyToken } = require("../middleware/auth.js");
const { scanQuota, uploadQuota, scanRateLimit } = require("../utils/quota.js");
const { withUserKeys } = require("../utils/userKeys.js");

const router = express.Router();

// Uploads live in server/uploads regardless of the shell's working directory.
const uploadDir = path.join(__dirname, "..", "uploads");
fs.mkdirSync(uploadDir, { recursive: true });

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: 32 * 1024 * 1024 } // VirusTotal's max upload size
});

// Order matters: authenticate, take the upload (so its size is known), then
// charge it against the day's allowance. A rejected upload is deleted on the
// way out rather than left in the scratch directory.
// withUserKeys runs after the session is known and before any engine is called,
// so VirusTotal sees this account's key when it has one and the server's when it
// does not. Nothing else about the scan changes.
router.post("/file", verifyToken, withUserKeys, scanRateLimit, upload.single("file"), uploadQuota, scanFile);
// Poll one analysis: 202 while VirusTotal is still working, 200 once it has a verdict.
router.get("/file/:id", verifyToken, withUserKeys, scanFileStatus);

module.exports = router;
