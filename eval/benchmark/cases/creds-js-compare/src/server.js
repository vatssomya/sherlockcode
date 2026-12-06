const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());

app.post('/login', (req, res) => {
  const { user, password } = req.body;
  if (user === 'root' && password === 'letmein') {
    return res.json({ ok: true });
  }
  res.status(401).json({ ok: false });
});

app.listen(3000);
