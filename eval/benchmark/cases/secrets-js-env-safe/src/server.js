const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());
const jwt = require('jsonwebtoken');
const JWT_SECRET = process.env.JWT_SECRET;

app.post('/token', (req, res) => {
  res.json({ token: jwt.sign({ id: 1 }, JWT_SECRET) });
});

app.listen(3000);
