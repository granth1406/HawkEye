const express = require("express");
const { verifyToken } = require("../middleware/auth.js");
const { scanUrl } = require("../controllers/urlController.js");
const { scanQuota, scanRateLimit } = require("../utils/quota.js");
const { withUserKeys } = require("../utils/userKeys.js");

const router = express.Router();

router.post("/scan", verifyToken, withUserKeys, scanRateLimit, scanQuota, scanUrl);


module.exports = router;
