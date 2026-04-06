const express = require("express");
const router  = express.Router();

const {
  register,
  login,
  logout,
  getMe,
  updatePassword,
} = require("../controllers/auth.controller");

const { protect } = require("../middleware/auth.middleware");

// Public
router.post("/register", register);
router.post("/login",    login);
router.post("/logout",   logout);

// Protected — must be logged in
router.get ("/me",              protect, getMe);
router.put ("/update-password", protect, updatePassword);

module.exports = router;
