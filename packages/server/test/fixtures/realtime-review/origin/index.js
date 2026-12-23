const { WebSocketServer } = require('ws');
const jwt = require('jsonwebtoken');

function verifyOrigin(info) {
  return info.origin === 'https://app.example.com';
}
const a = new WebSocketServer({ port: 1, path: '/a', verifyClient: verifyOrigin });
a.on('connection', (ws) => ws.on('message', (d) => ws.send(d)));

const b = new WebSocketServer({ port: 2, path: '/b', verifyClient(info, cb) { cb(info.origin === 'https://x'); } });
b.on('connection', (ws) => ws.on('message', (d) => ws.send(d)));

const c = new WebSocketServer({
  port: 3, path: '/c',
  verifyClient(info, cb) {
    if (info.origin !== 'https://x') return cb(false);
    jwt.verify(info.req.headers.authorization, process.env.KEY, (err) => cb(!err));
  },
});
c.on('connection', (ws) => ws.on('message', (d) => ws.send(d)));
