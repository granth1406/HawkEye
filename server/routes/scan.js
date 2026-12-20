const express = require("express");
const path = require("path");
const fs = require("fs");
const multer = require("multer");
const { scanFile, scanFileStatus } = require("../controllers/scanController.js");
const { verifyToken } = require("../middleware/auth.js");

const router = express.Router();

// Uploads live in server/uploads regardless of the shell's working directory.
const uploadDir = path.join(__dirname, "..", "uploads");
fs.mkdirSync(uploadDir, { recursive: true });

const upload = multer({
  dest: uploadDir,
  limits: { fileSize: 32 * 1024 * 1024 } // VirusTotal's max upload size
});

router.post("/file", verifyToken, upload.single("file"), scanFile);
// Poll one analysis: 202 while VirusTotal is still working, 200 once it has a verdict.
router.get("/file/:id", verifyToken, scanFileStatus);

module.exports = router;
