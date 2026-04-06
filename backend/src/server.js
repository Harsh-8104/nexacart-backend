require("dotenv").config();
require("express-async-errors"); // patches async route errors into next(err)

const express      = require("express");
const cors         = require("cors");
const helmet       = require("helmet");
const morgan       = require("morgan");
const cookieParser = require("cookie-parser");
const rateLimit    = require("express-rate-limit");

const connectDB    = require("./config/db");
const errorHandler = require("./middleware/errorHandler");
const authRoutes   = require("./routes/auth.routes");

const app = express();

// ── Security headers ─────────────────────────────────────────
app.use(helmet());

// ── CORS — allows your Netlify frontend to send cookies ──────
app.use(
  cors({
    origin: process.env.CLIENT_URL,
    credentials: true,                    // required for cookies
    methods: ["GET", "POST", "PUT", "DELETE", "PATCH"],
  })
);

// ── Body / cookie parsers ─────────────────────────────────────
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());

// ── Request logging (dev only) ───────────────────────────────
if (process.env.NODE_ENV === "development") {
  app.use(morgan("dev"));
}

// ── Rate limiting ─────────────────────────────────────────────
// Stricter limit on auth routes to prevent brute-force
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,  // 15 minutes
  max: 20,
  message: { success: false, message: "Too many attempts. Try again in 15 minutes." },
});

// ── Routes ───────────────────────────────────────────────────
app.use("/api/v1/auth", authLimiter, authRoutes);

// ── Health check ─────────────────────────────────────────────
app.get("/api/health", (req, res) => {
  res.json({ success: true, message: "NexaCart API is alive 🚀" });
});

// ── 404 ───────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ success: false, message: `Route ${req.originalUrl} not found` });
});

// ── Global error handler (must be last) ──────────────────────
app.use(errorHandler);

// ── Start ─────────────────────────────────────────────────────
const PORT = process.env.PORT || 5000;

connectDB().then(() => {
  app.listen(PORT, () => {
    console.log(`🚀 Server running on port ${PORT} [${process.env.NODE_ENV}]`);
  });
});
