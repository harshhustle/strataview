const express = require('express');
const { Pool } = require('pg');
const app = express();
const pool = new Pool();
app.get('/api/notes', async (req, res) => {
  const { rows } = await pool.query('SELECT id, body FROM notes');
  res.json(rows);
});
app.listen(3000);
