const { WebSocketServer } = require('ws');
const jwt = require('jsonwebtoken');
const pg = require('pg');
const db = new pg.Pool();
const KEY = process.env.KEY;

const userWss = new WebSocketServer({
  port: 8081,
  verifyClient: ({ req }, cb) => { try { jwt.verify(req.headers.authorization, KEY); cb(true); } catch { cb(false, 401); } },
});
userWss.on('connection', (ws) => ws.on('message', (d) => { const { text } = JSON.parse(d); ws.send(text); }));

const opsWss = new WebSocketServer({ port: 8082 });
opsWss.on('connection', (ws) => ws.on('message', async (d) => {
  const { cmd } = JSON.parse(d);
  await db.query('DELETE FROM jobs WHERE id=$1', [cmd]);
}));
