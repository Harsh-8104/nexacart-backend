const sendToken = (user, statusCode, res) => {
  // 1. Sign the JWT
  const token = user.getJWT();

  // 2. Cookie options
  const cookieOptions = {
    expires: new Date(
      Date.now() + Number(process.env.JWT_COOKIE_EXPIRE) * 24 * 60 * 60 * 1000
    ),
    httpOnly: true,                                        // JS can't read it — XSS safe
    secure: process.env.NODE_ENV === "production",         // HTTPS only in prod
    sameSite: process.env.NODE_ENV === "production" ? "none" : "lax",
  };

  // 3. Strip password before sending user object
  user.password = undefined;

  res
    .status(statusCode)
    .cookie("token", token, cookieOptions)
    .json({ success: true, token, user });
};

module.exports = sendToken;
