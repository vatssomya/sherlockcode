const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());
const jwt = require('jsonwebtoken');
const JWT_SECRET = 'k8s9d7f6g5h4j3k2l1m0';

app.post('/token', (req, res) => {
  res.json({ token: jwt.sign({ id: 1 }, JWT_SECRET) });
});

app.listen(3000);
