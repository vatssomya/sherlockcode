const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());
const cors = require('cors');
app.use(cors({ origin: true, credentials: true }));

app.get('/api/me', (req, res) => res.json({}));

app.listen(3000);
