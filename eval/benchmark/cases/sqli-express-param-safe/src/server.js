const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());

app.get('/api/items', (req, res) => {
  db.query('SELECT * FROM items WHERE category = ?', [req.query.category], (err, rows) => res.json(rows));
});

app.listen(3000);
