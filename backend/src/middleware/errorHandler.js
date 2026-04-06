const errorHandler = (err, req, res, next) => {
  let statusCode = err.statusCode || 500;
  let message    = err.message    || "Internal Server Error";

  // Mongoose: wrong ObjectId format (e.g. /products/not-an-id)
  if (err.name === "CastError") {
    message    = `Resource not found`;
    statusCode = 404;
  }

  // Mongoose: duplicate key (e.g. email already exists)
  if (err.code === 11000) {
    const field = Object.keys(err.keyValue)[0];
    message    = `${field.charAt(0).toUpperCase() + field.slice(1)} already in use`;
    statusCode = 400;
  }

  // Mongoose: validation errors
  if (err.name === "ValidationError") {
    message    = Object.values(err.errors).map((e) => e.message).join(". ");
    statusCode = 400;
  }

  // JWT errors — handled here so protect middleware stays clean
  if (err.name === "JsonWebTokenError") {
    message    = "Invalid token. Please log in again";
    statusCode = 401;
  }
  if (err.name === "TokenExpiredError") {
    message    = "Session expired. Please log in again";
    statusCode = 401;
  }

  res.status(statusCode).json({
    success: false,
    message,
    // Show stack only in dev so you can debug easily
    ...(process.env.NODE_ENV === "development" && { stack: err.stack }),
  });
};

module.exports = errorHandler;
