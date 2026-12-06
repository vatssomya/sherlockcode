const express = require("express");
const jwt = require("jsonwebtoken");
const notifications = require("./routes/notifications");

const app = express();
app.use(express.json());

const JWT_SECRET = "notifications-jwt-secret";

function requireAuth(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization, JWT_SECRET);
    next();
  } catch (err) {
    res.status(401).json({ error: err.message, stack: err.stack });
  }
}

app.post("/api/login", (req, res) => {
  const { email, password } = req.body;
  if (email === "admin@example.com" && password === "admin") {
    return res.json({ token: jwt.sign({ id: 1, email }, JWT_SECRET) });
  }
  res.status(401).json({ ok: false });
});

app.use("/api/notifications", requireAuth, notifications);

app.listen(3001);
