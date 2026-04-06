const User      = require("../models/user.model");
const AppError  = require("../utils/AppError");
const sendToken = require("../utils/sendToken");

// ── POST /api/v1/auth/register ───────────────────────────────
exports.register = async (req, res, next) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password) {
    return next(new AppError("Please provide name, email and password", 400));
  }

  // Check duplicate before Mongoose throws 11000 (friendlier message)
  const exists = await User.findOne({ email });
  if (exists) return next(new AppError("Email already registered", 400));

  const user = await User.create({ name, email, password });
  sendToken(user, 201, res);
};

// ── POST /api/v1/auth/login ──────────────────────────────────
exports.login = async (req, res, next) => {
  const { email, password } = req.body;

  if (!email || !password) {
    return next(new AppError("Please provide email and password", 400));
  }

  // .select("+password") is required because password has select:false in schema
  const user = await User.findOne({ email }).select("+password");
  if (!user || !(await user.comparePassword(password))) {
    return next(new AppError("Invalid email or password", 401));
    // Single vague message — don't reveal which field was wrong
  }

  sendToken(user, 200, res);
};

// ── POST /api/v1/auth/logout ─────────────────────────────────
exports.logout = (req, res) => {
  res
    .cookie("token", "none", {
      expires: new Date(Date.now() + 5 * 1000), // expires in 5 sec
      httpOnly: true,
    })
    .json({ success: true, message: "Logged out" });
};

// ── GET /api/v1/auth/me  (protected) ─────────────────────────
exports.getMe = async (req, res) => {
  // req.user is set by the protect middleware
  const user = await User.findById(req.user.id);
  res.json({ success: true, user });
};

// ── PUT /api/v1/auth/update-password  (protected) ────────────
exports.updatePassword = async (req, res, next) => {
  const { currentPassword, newPassword } = req.body;

  if (!currentPassword || !newPassword) {
    return next(new AppError("Please provide current and new password", 400));
  }

  const user = await User.findById(req.user.id).select("+password");

  if (!(await user.comparePassword(currentPassword))) {
    return next(new AppError("Current password is incorrect", 401));
  }

  user.password = newPassword;
  await user.save(); // triggers bcrypt hash in pre-save hook

  sendToken(user, 200, res);
};
