const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());

app.post('/api/auth/login', async (req, res) => {
  const ok = await db.checkPassword(req.body.email, req.body.password);
  res.status(ok ? 200 : 401).json({ ok });
});

app.listen(3000);
