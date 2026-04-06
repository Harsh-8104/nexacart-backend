const mongoose = require("mongoose");
const bcrypt   = require("bcryptjs");
const jwt      = require("jsonwebtoken");
const crypto   = require("crypto");

const userSchema = new mongoose.Schema(
  {
    name: {
      type: String,
      required: [true, "Name is required"],
      trim: true,
      maxlength: [50, "Name cannot exceed 50 characters"],
    },
    email: {
      type: String,
      required: [true, "Email is required"],
      unique: true,
      lowercase: true,
      match: [/^\S+@\S+\.\S+$/, "Please enter a valid email"],
    },
    password: {
      type: String,
      required: [true, "Password is required"],
      minlength: [8, "Password must be at least 8 characters"],
      select: false,   // never returned in queries by default
    },
    role: {
      type: String,
      enum: ["user", "admin"],
      default: "user",
    },
    avatar: {
      public_id: String,
      url: { type: String, default: "" },
    },
    // For password reset flow (Phase 5)
    resetPasswordToken:  String,
    resetPasswordExpire: Date,
  },
  { timestamps: true }
);

// ── Hash password before every save ─────────────────────────
userSchema.pre("save", async function (next) {
  if (!this.isModified("password")) return next();   // skip if not changed
  this.password = await bcrypt.hash(this.password, 12);
  next();
});

// ── Sign and return a JWT ────────────────────────────────────
userSchema.methods.getJWT = function () {
  return jwt.sign(
    { id: this._id, role: this.role },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRE }
  );
};

// ── Compare plain password with stored hash ──────────────────
userSchema.methods.comparePassword = async function (entered) {
  return bcrypt.compare(entered, this.password);
};

// ── Generate a password-reset token ─────────────────────────
userSchema.methods.getResetPasswordToken = function () {
  const rawToken = crypto.randomBytes(20).toString("hex");

  // Store hashed version in DB
  this.resetPasswordToken = crypto
    .createHash("sha256")
    .update(rawToken)
    .digest("hex");

  this.resetPasswordExpire = Date.now() + 15 * 60 * 1000; // 15 min

  return rawToken; // send the raw token to the user's email
};

module.exports = mongoose.model("User", userSchema);
