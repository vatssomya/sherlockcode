const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());

app.get('/api/stats', async (req, res) => {
  try {
    res.json(await db.stats());
  } catch (err) {
    res.status(500).json({ error: err.stack });
  }
});

app.listen(3000);
