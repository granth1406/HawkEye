// server/middleware/auth.js
const jwt = require("jsonwebtoken");

/**
 * Verifies the `Authorization: Bearer <jwt>` header.
 * Exposes the decoded payload as both `req.user` and `req.userId` so every
 * controller can rely on one shape.
 */
const verifyToken = (req, res, next) => {
  try {
    const authHeader = req.headers.authorization || req.headers['authorization'];
    if (!authHeader) {
      return res.status(401).json({ error: "No token provided" });
    }

    const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7) : authHeader;
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    req.user = decoded;
    req.userId = decoded.id || decoded._id;
    next();
  } catch (err) {
    return res.status(401).json({ error: "Invalid or expired token" });
  }
};

module.exports = { verifyToken };
