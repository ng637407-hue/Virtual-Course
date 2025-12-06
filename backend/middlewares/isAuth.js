import jwt from "jsonwebtoken";

const isAuth = (req, res, next) => {
  try {
    let token = req.cookies?.token;

    // -------------------------
    // 1️⃣ Token missing
    // -------------------------
    if (!token || token === "null" || token === "undefined") {
      return res.status(401).json({
        success: false,
        message: "No token, authorization denied"
      });
    }

    // -------------------------
    // 2️⃣ Verify JWT safely
    // -------------------------
    let decoded;
    try {
      decoded = jwt.verify(token, process.env.JWT_SECRET);
    } catch (err) {
      return res.status(401).json({
        success: false,
        message: "Invalid or malformed token",
      });
    }

    // -------------------------
    // 3️⃣ Attach user info
    // -------------------------
    req.userId = decoded.userId;
    next();

  } catch (error) {
    console.log("AUTH ERROR:", error);
    return res.status(500).json({ message: "Internal server error" });
  }
};

export default isAuth;
