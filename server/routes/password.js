const express = require("express");
const { verifyToken } = require("../middleware/auth.js");
const { checkPassword, checkMultiplePasswords } = require("../controllers/passwordController.js");
const { scanQuota, scanRateLimit } = require("../utils/quota.js");
const { withUserKeys } = require("../utils/userKeys.js");

const router = express.Router();

// Single password check
router.post("/check", verifyToken, withUserKeys, scanRateLimit, scanQuota, checkPassword);

// Bulk password check (up to 50 passwords)
router.post("/check-multiple", verifyToken, withUserKeys, scanRateLimit, scanQuota, checkMultiplePasswords);

// Get breach details (HaveIBeenPwned database info)

module.exports = router;