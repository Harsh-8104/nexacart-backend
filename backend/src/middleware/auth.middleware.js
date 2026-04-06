const jwt      = require("jsonwebtoken");
const User     = require("../models/user.model");
const AppError = require("../utils/AppError");

// ── protect ──────────────────────────────────────────────────
// Reads token from HttpOnly cookie OR Authorization header.
// Attaches req.user so downstream controllers know who's calling.
exports.protect = async (req, res, next) => {
  let token;

  if (req.cookies?.token) {
    token = req.cookies.token;
  } else if (req.headers.authorization?.startsWith("Bearer ")) {
    token = req.headers.authorization.split(" ")[1];
  }

  if (!token) {
    return next(new AppError("Please log in to access this resource", 401));
  }

  // Will throw JsonWebTokenError or TokenExpiredError — caught by errorHandler
  const decoded = jwt.verify(token, process.env.JWT_SECRET);

  const user = await User.findById(decoded.id);
  if (!user) return next(new AppError("User belonging to this token no longer exists", 401));

  req.user = user;
  next();
};

// ── authorize ─────────────────────────────────────────────────
// Usage: router.delete("/...", protect, authorize("admin"), handler)
exports.authorize = (...roles) => (req, res, next) => {
  if (!roles.includes(req.user.role)) {
    return next(
      new AppError(`Role '${req.user.role}' is not allowed to perform this action`, 403)
    );
  }
  next();
};
