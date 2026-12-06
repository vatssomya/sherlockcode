const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());
const auth = require('./auth');

app.get('/api/messages/:id', auth, (req, res) => {
  db.query('SELECT * FROM messages WHERE id = ? AND user_id = ?', [req.params.id, req.user.id], (err, rows) => res.json(rows[0]));
});

app.listen(3000);
