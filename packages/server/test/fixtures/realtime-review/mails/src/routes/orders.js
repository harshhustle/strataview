const pg = require('pg');
const db = new pg.Pool();
module.exports = (app) => {
  app.get('/api/orders', async (req, res) => res.json(await db.query('SELECT * FROM orders')));
  app.delete('/api/orders/:id', async (req, res) => res.json(await db.query('DELETE FROM orders WHERE id=$1', [req.params.id])));
};
