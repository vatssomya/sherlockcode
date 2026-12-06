const express = require('express');
const db = require('./db');

const app = express();
app.use(express.json());

app.get('/api/stats', async (req, res) => {
  try {
    res.json(await db.stats());
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Internal error' });
  }
});

app.listen(3000);
