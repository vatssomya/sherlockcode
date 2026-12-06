const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());

app.get('/api/items', (req, res) => {
  const category = req.query.category;
  db.query(`SELECT * FROM items WHERE category = '${category}'`, (err, rows) => res.json(rows));
});

app.listen(3000);
