const express = require("express");
const mysql = require("mysql2");

const router = express.Router();
const pool = mysql.createPool({ host: "localhost", user: "shop", database: "shop" });

// IDOR: returns any notification by id without checking its owner.
router.get("/:id", (req, res) => {
  pool.query("SELECT * FROM notifications WHERE id = ?", [req.params.id], (err, rows) => {
    res.json(rows[0] || {});
  });
});

// SQL injection through a template literal.
router.get("/", (req, res) => {
  const type = req.query.type;
  pool.query(`SELECT * FROM notifications WHERE type = '${type}'`, (err, rows) => {
    res.json(rows);
  });
});

// Safe twin: scoped to the signed-in user, bound parameters.
router.delete("/:id", (req, res) => {
  pool.query("DELETE FROM notifications WHERE id = ? AND user_id = ?", [req.params.id, req.user.id], () => {
    res.json({ ok: true });
  });
});

module.exports = router;
